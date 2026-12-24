package anytls

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"go.uber.org/goleak"
)

// fakeTCPPair runs service on a loopback listener and returns a client that
// dials it. Each accepted connection's NewConnection result goes to the
// returned channel. The caller closes the client.
func fakeTCPPair(t *testing.T, config ServiceConfig) (*Client, <-chan error) {
	t.Helper()
	config.Users = []User{{Name: "alice", Password: "secret"}}
	config.PaddingScheme = padding.DefaultPaddingScheme
	config.Handler = discardHandler{}
	config.Logger = logger.NOP()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	served := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		listener.Close()
		if err != nil {
			served <- err
			return
		}
		served <- service.NewConnection(context.Background(), conn, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
	}()
	client, err := NewClient(context.Background(), ClientConfig{
		Password: "secret",
		Logger:   logger.NOP(),
		DialOut: func(ctx context.Context) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp", listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client, served
}

// After an accepted upgrade both sides hold the same connection with nothing
// framed on it: what one writes, the other reads verbatim, and neither closed
// it.
func TestFakeTCPUpgrade(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	type handled struct {
		user     string
		password [32]byte
		offer    string
	}
	handledCh := make(chan handled, 1)
	type ran struct {
		read  string
		extra int
		err   error
	}
	ranCh := make(chan ran, 1)
	client, served := fakeTCPPair(t, ServiceConfig{
		FakeTCPHandler: func(ctx context.Context, conn net.Conn, passwordSha256 [32]byte, offer []byte) ([]byte, func(bool), error) {
			user, _ := auth.UserFromContext[string](ctx)
			handledCh <- handled{user: user, password: passwordSha256, offer: string(offer)}
			return []byte("answer"), func(bool) {
				defer conn.Close()
				var r ran
				ping := make([]byte, 5)
				if _, r.err = io.ReadFull(conn, ping); r.err == nil {
					r.read = string(ping)
					if _, r.err = conn.Write([]byte("pong!")); r.err == nil {
						var rest []byte
						rest, r.err = io.ReadAll(conn)
						r.extra = len(rest)
					}
				}
				ranCh <- r
			}, nil
		},
	})
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, answer, err := client.UpgradeFakeTCP(ctx, []byte("offer"))
	if err != nil {
		t.Fatalf("UpgradeFakeTCP: %v", err)
	}
	defer conn.Close()
	if string(answer) != "answer" {
		t.Fatalf("answer = %q", answer)
	}
	h := <-handledCh
	if h.user != "alice" || h.password != sha256.Sum256([]byte("secret")) || h.offer != "offer" {
		t.Fatalf("handler saw user %q, password %x, offer %q", h.user, h.password, h.offer)
	}

	if _, err = conn.Write([]byte("ping!")); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	pong := make([]byte, 5)
	if _, err = io.ReadFull(conn, pong); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(pong) != "pong!" {
		t.Fatalf("client read %q", pong)
	}
	if err = conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	rest, err := io.ReadAll(conn)
	if err != nil || len(rest) != 0 {
		t.Fatalf("client read %d more bytes after pong, err %v", len(rest), err)
	}

	r := <-ranCh
	if r.err != nil || r.read != "ping!" || r.extra != 0 {
		t.Fatalf("server read %q and %d more bytes, err %v", r.read, r.extra, r.err)
	}
	if err = <-served; err != nil {
		t.Fatalf("NewConnection: %v", err)
	}
}

func TestFakeTCPUpgradeUnsupported(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)
	client, served := fakeTCPPair(t, ServiceConfig{})
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := client.UpgradeFakeTCP(ctx, []byte("offer"))
	if !errors.Is(err, ErrFakeTCPUnsupported) {
		t.Fatalf("UpgradeFakeTCP = %v, %v; want ErrFakeTCPUnsupported", conn, err)
	}
	if err = <-served; err != nil {
		t.Fatalf("NewConnection: %v", err)
	}
}

func TestFakeTCPUpgradeRefused(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)
	client, served := fakeTCPPair(t, ServiceConfig{
		FakeTCPHandler: func(context.Context, net.Conn, [32]byte, []byte) ([]byte, func(bool), error) {
			return nil, nil, errors.New("no repair here")
		},
	})
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := client.UpgradeFakeTCP(ctx, []byte("offer"))
	var refused *FakeTCPRefusedError
	if !errors.As(err, &refused) || refused.Reason != "no repair here" {
		t.Fatalf("UpgradeFakeTCP error = %v; want a refusal saying %q", err, "no repair here")
	}
	if err = <-served; err != nil {
		t.Fatalf("NewConnection: %v", err)
	}
}

// A server that never answers holds the upgrade only as long as ctx.
func TestFakeTCPUpgradeFollowsContext(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)
	release := make(chan struct{})
	client, served := fakeTCPPair(t, ServiceConfig{
		FakeTCPHandler: func(context.Context, net.Conn, [32]byte, []byte) ([]byte, func(bool), error) {
			<-release
			return nil, nil, errors.New("too late")
		},
	})
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, _, err := client.UpgradeFakeTCP(ctx, []byte("offer"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("UpgradeFakeTCP error = %v; want the context's", err)
	}
	close(release)
	<-served
}
