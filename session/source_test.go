package session

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// sourceTestClient returns a client whose dials reach a server session that
// accepts forwarded sources when accept is set. Each server stream reads
// four bytes, reports its forwarded source on the returned channel, and
// echoes the four bytes back.
func sourceTestClient(t *testing.T, accept bool) (*Client, <-chan M.Socksaddr) {
	t.Helper()
	sources := make(chan M.Socksaddr, 16)
	var lock sync.Mutex
	var servers []*Session
	client := NewClient(context.Background(), logger.NOP(), func(ctx context.Context) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		server := NewServerSession(serverConn, func(stream *Stream) {
			defer stream.Close()
			payload := make([]byte, 4)
			if _, err := io.ReadFull(stream, payload); err != nil {
				return
			}
			sources <- stream.ForwardedSource()
			_, _ = stream.Write(payload)
		}, testPadding(), logger.NOP())
		server.SetAcceptForwardedSource(accept)
		go server.Run()
		lock.Lock()
		servers = append(servers, server)
		lock.Unlock()
		return clientConn, nil
	}, testPadding(), 0, 0, 0, 0, 0, 0, 0, 0, 0, false, nil, "")
	t.Cleanup(func() {
		client.Close()
		lock.Lock()
		defer lock.Unlock()
		for _, server := range servers {
			server.Close()
		}
	})
	return client, sources
}

// sourceRoundTrip opens a stream, sends source when it is valid, then checks that
// the stream still carries data, and returns whether the source was sent and
// what the server saw.
func sourceRoundTrip(t *testing.T, client *Client, sources <-chan M.Socksaddr, source M.Socksaddr) (bool, M.Socksaddr) {
	t.Helper()
	ctx := testContext(t)
	conn, err := client.CreateStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var sent bool
	if source.IsValid() {
		sent, err = conn.(*Stream).SendForwardedSource(ctx, source)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err = conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err = io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "ping" {
		t.Fatalf("reply %q", reply)
	}
	select {
	case seen := <-sources:
		return sent, seen
	case <-ctx.Done():
		t.Fatal("server stream did not report")
	}
	return false, M.Socksaddr{}
}

func TestForwardedSourceReachesServer(t *testing.T) {
	checkLeaks(t)
	client, sources := sourceTestClient(t, true)
	for _, test := range []struct {
		send, want string
	}{
		{"203.0.113.7:51234", "203.0.113.7:51234"},
		{"[2001:db8::1]:443", "[2001:db8::1]:443"},
		// An IPv4 address mapped into IPv6 arrives as IPv4.
		{"[::ffff:198.51.100.2]:80", "198.51.100.2:80"},
	} {
		sent, seen := sourceRoundTrip(t, client, sources, M.ParseSocksaddr(test.send))
		if !sent {
			t.Fatalf("%s: not sent to a server that offered", test.send)
		}
		if seen.String() != test.want {
			t.Fatalf("%s: server saw %s, want %s", test.send, seen, test.want)
		}
	}
}

func TestForwardedSourceNotSentWithoutOffer(t *testing.T) {
	checkLeaks(t)
	client, sources := sourceTestClient(t, false)
	// The first stream waits for the server's settings, the second finds
	// them already received.
	for i := 0; i < 2; i++ {
		sent, seen := sourceRoundTrip(t, client, sources, M.ParseSocksaddr("203.0.113.7:51234"))
		if sent || seen.IsValid() {
			t.Fatalf("stream %d: sent %v, server saw %s", i, sent, seen)
		}
	}
}

func TestStreamWithoutForwardedSource(t *testing.T) {
	checkLeaks(t)
	client, sources := sourceTestClient(t, true)
	if _, seen := sourceRoundTrip(t, client, sources, M.Socksaddr{}); seen.IsValid() {
		t.Fatalf("server saw %s for a stream without one", seen)
	}
}

func TestForwardedSourceRejectsDomain(t *testing.T) {
	checkLeaks(t)
	client, sources := sourceTestClient(t, true)
	if sent, seen := sourceRoundTrip(t, client, sources, M.ParseSocksaddr("example.com:80")); sent || seen.IsValid() {
		t.Fatalf("domain source: sent %v, server saw %s", sent, seen)
	}
}

// A server that does not accept sources skips a source frame it was sent
// anyway, and the stream goes on.
func TestForwardedSourceIgnoredByServerThatDidNotOffer(t *testing.T) {
	checkLeaks(t)
	client, sources := sourceTestClient(t, false)
	ctx := testContext(t)
	conn, err := client.CreateStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream := conn.(*Stream)
	f := newFrame(cmdStreamSource, stream.id)
	f.data = []byte{1, 203, 0, 113, 7, 0, 80}
	if _, err = stream.sess.writeControlFrame(f); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err = io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if seen := <-sources; seen.IsValid() {
		t.Fatalf("server saw %s", seen)
	}
}

// A server that never answers the settings gets the stream without its
// source once the wait runs out.
func TestForwardedSourceFailsOpenWithoutServerSettings(t *testing.T) {
	checkLeaks(t)
	saved := forwardedSourceWait
	forwardedSourceWait = 50 * time.Millisecond
	t.Cleanup(func() { forwardedSourceWait = saved })

	clientConn, serverConn := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, serverConn) }()
	t.Cleanup(func() { serverConn.Close() })
	client := NewClientSession(clientConn, testPadding(), logger.NOP(), 0, "")
	go client.Run()
	t.Cleanup(func() { client.Close() })
	stream, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	sent, err := stream.SendForwardedSource(testContext(t), M.ParseSocksaddr("203.0.113.7:1"))
	if err != nil || sent {
		t.Fatalf("sent %v, err %v", sent, err)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("waited %s", waited)
	}
}
