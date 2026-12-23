package anytls

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"go.uber.org/goleak"
)

type seenStream struct {
	source, forwarded, destination M.Socksaddr
}

type recordHandler chan seenStream

func (h recordHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	forwarded, _ := ForwardedSourceFromContext(ctx)
	h <- seenStream{source, forwarded, destination}
	conn.Close()
}

// The handler finds the source a client forwards in its context, next to the
// connection's own peer, and only from a server that accepts sources.
func TestServiceForwardedSource(t *testing.T) {
	for _, accept := range []bool{true, false} {
		t.Run(map[bool]string{true: "accept", false: "refuse"}[accept], func(t *testing.T) {
			ignore := goleak.IgnoreCurrent()
			defer goleak.VerifyNone(t, ignore)
			seen := make(recordHandler, 4)
			service, err := NewService(ServiceConfig{
				Users:                 []User{{Name: "relay", Password: "secret"}},
				PaddingScheme:         padding.DefaultPaddingScheme,
				Handler:               seen,
				Logger:                logger.NOP(),
				AcceptForwardedSource: accept,
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			peer := M.ParseSocksaddr("192.0.2.1:40000")
			client, err := NewClient(context.Background(), ClientConfig{
				Password: "secret",
				Logger:   logger.NOP(),
				DialOut: func(ctx context.Context) (net.Conn, error) {
					clientConn, serverConn := net.Pipe()
					go service.NewConnection(context.Background(), serverConn, peer, nil)
					return clientConn, nil
				},
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer client.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			user := M.ParseSocksaddr("203.0.113.7:51234")
			destination := M.ParseSocksaddr("example.com:443")
			for i := 0; i < 2; i++ {
				source := user
				if i == 1 {
					// A stream without a source on the same session.
					source = M.Socksaddr{}
				}
				conn, err := client.CreateProxyFrom(ctx, source, destination)
				if err != nil {
					t.Fatalf("CreateProxyFrom: %v", err)
				}
				got := <-seen
				conn.Close()
				want := seenStream{peer, M.Socksaddr{}, destination}
				if accept && i == 0 {
					want.forwarded = user
				}
				if got != want {
					t.Fatalf("stream %d: handler saw %+v, want %+v", i, got, want)
				}
			}
		})
	}
}
