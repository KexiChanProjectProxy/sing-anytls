package anytls

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// The pool options of a running client can be read, raised to warm the pool
// up at once, and lowered and trimmed to empty it at once.
func TestClientPoolOptionsRoundTrip(t *testing.T) {
	service, err := NewService(ServiceConfig{
		Users:         []User{{Name: "alice", Password: "secret"}},
		PaddingScheme: padding.DefaultPaddingScheme,
		Handler:       discardHandler{},
		Logger:        logger.NOP(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	client, err := NewClient(context.Background(), ClientConfig{
		Password:                 "secret",
		Logger:                   logger.NOP(),
		IdleSessionCheckInterval: time.Hour,
		CloseAfterIdle:           time.Hour,
		DialOut: func(ctx context.Context) (net.Conn, error) {
			clientConn, serverConn := net.Pipe()
			go service.NewConnection(context.Background(), serverConn, M.Socksaddr{}, nil)
			return clientConn, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	options := client.PoolOptions()
	if options.IdleSessionCheckInterval != time.Hour || options.IdleSessionTimeout != 30*time.Second || options.CloseAfterIdle != time.Hour {
		t.Fatalf("PoolOptions = %+v", options)
	}
	options.EnsureIdleSession = 2
	options.MinIdleSession = 2
	if err = client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(client.IdleSessions()) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("%d idle sessions, want 2 well before the check interval", len(client.IdleSessions()))
		}
		time.Sleep(5 * time.Millisecond)
	}

	options.EnsureIdleSession = 0
	options.MinIdleSession = 0
	if err = client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	if closed := client.TrimIdleSessions(max(options.MinIdleSession, options.EnsureIdleSession)); closed != 2 {
		t.Fatalf("TrimIdleSessions closed %d, want 2", closed)
	}
	if n := len(client.IdleSessions()); n != 0 {
		t.Fatalf("%d idle sessions after trimming", n)
	}

	options.Heartbeat = -time.Second
	if err = client.SetPoolOptions(options); err == nil {
		t.Fatal("negative heartbeat accepted")
	}
}
