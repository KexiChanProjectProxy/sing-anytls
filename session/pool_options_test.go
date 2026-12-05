package session

import (
	"context"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// poolTestClient returns a client whose every dial reaches a new echo server
// session, after gate is closed when it is not nil, and the number of dials
// started.
func poolTestClient(t *testing.T, checkInterval time.Duration, disableReuse bool, gate chan struct{}) (*Client, *atomic.Int32) {
	t.Helper()
	var dials atomic.Int32
	var lock sync.Mutex
	var servers []*Session
	client := NewClient(context.Background(), logger.NOP(), func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		if gate != nil {
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		clientConn, serverConn := net.Pipe()
		server := NewServerSession(serverConn, func(stream *Stream) {
			_, _ = io.Copy(stream, stream)
		}, testPadding(), logger.NOP())
		go server.Run()
		lock.Lock()
		servers = append(servers, server)
		lock.Unlock()
		return clientConn, nil
	}, testPadding(), checkInterval, time.Hour, 0, 0, 0, 0, 0, 0, 0, disableReuse, nil, "")
	t.Cleanup(func() {
		client.Close()
		lock.Lock()
		defer lock.Unlock()
		for _, server := range servers {
			server.Close()
		}
	})
	return client, &dials
}

func idleCount(c *Client) int {
	c.idleSessionLock.Lock()
	defer c.idleSessionLock.Unlock()
	return c.idleSession.Len()
}

func idleSessions(c *Client) []*Session {
	c.idleSessionLock.Lock()
	defer c.idleSessionLock.Unlock()
	var sessions []*Session
	for it := c.idleSession.Iterate(); it.IsNotEnd(); it.MoveToNext() {
		sessions = append(sessions, it.Value())
	}
	return sessions
}

func TestPoolOptionsReturnsEffectiveDefaults(t *testing.T) {
	client := NewClient(context.Background(), logger.NOP(), nil, testPadding(),
		3*time.Second, 0, time.Minute, time.Second, 1, 2, 3, 4, 5*time.Second, false, nil, "meta")
	defer client.Close()
	client.SetSessionRetirement(7*time.Second, 8*time.Second)
	want := PoolOptions{
		IdleSessionCheckInterval:    30 * time.Second,
		IdleSessionTimeout:          30 * time.Second,
		MinIdleSession:              1,
		MinIdleSessionForAge:        2,
		EnsureIdleSession:           3,
		EnsureIdleSessionCreateRate: 4,
		Heartbeat:                   5 * time.Second,
		MaxConnectionLifetime:       time.Minute,
		ConnectionLifetimeJitter:    time.Second,
		CloseAfterIdle:              7 * time.Second,
		CloseAfterLifetime:          8 * time.Second,
		ClientMetadata:              "meta",
	}
	if got := client.PoolOptions(); got != want {
		t.Fatalf("PoolOptions = %+v, want %+v", got, want)
	}

	update := PoolOptions{IdleSessionCheckInterval: 5 * time.Second, IdleSessionTimeout: time.Minute}
	if err := client.SetPoolOptions(update); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	want = PoolOptions{IdleSessionCheckInterval: 30 * time.Second, IdleSessionTimeout: time.Minute}
	if got := client.PoolOptions(); got != want {
		t.Fatalf("PoolOptions after update = %+v, want %+v", got, want)
	}
}

func TestSetPoolOptionsRejectsNegatives(t *testing.T) {
	client := NewClient(context.Background(), logger.NOP(), nil, testPadding(),
		time.Hour, time.Hour, 0, 0, 1, 0, 0, 0, 0, false, nil, "")
	defer client.Close()
	before := client.PoolOptions()
	for name, mutate := range map[string]func(*PoolOptions){
		"IdleSessionCheckInterval":    func(o *PoolOptions) { o.IdleSessionCheckInterval = -1 },
		"IdleSessionTimeout":          func(o *PoolOptions) { o.IdleSessionTimeout = -1 },
		"MinIdleSession":              func(o *PoolOptions) { o.MinIdleSession = -1 },
		"MinIdleSessionForAge":        func(o *PoolOptions) { o.MinIdleSessionForAge = -1 },
		"EnsureIdleSession":           func(o *PoolOptions) { o.EnsureIdleSession = -1 },
		"EnsureIdleSessionCreateRate": func(o *PoolOptions) { o.EnsureIdleSessionCreateRate = -1 },
		"Heartbeat":                   func(o *PoolOptions) { o.Heartbeat = -1 },
		"MaxConnectionLifetime":       func(o *PoolOptions) { o.MaxConnectionLifetime = -1 },
		"ConnectionLifetimeJitter":    func(o *PoolOptions) { o.ConnectionLifetimeJitter = -1 },
		"CloseAfterIdle":              func(o *PoolOptions) { o.CloseAfterIdle = -1 },
		"CloseAfterLifetime":          func(o *PoolOptions) { o.CloseAfterLifetime = -1 },
	} {
		options := before
		options.MinIdleSession = 9
		mutate(&options)
		if err := client.SetPoolOptions(options); err == nil {
			t.Errorf("negative %s accepted", name)
		}
		if got := client.PoolOptions(); got != before {
			t.Fatalf("rejected update to %s changed the options to %+v", name, got)
		}
	}
}

func TestSetPoolOptionsAfterCloseFails(t *testing.T) {
	client, dials := poolTestClient(t, time.Hour, false, nil)
	before := client.PoolOptions()
	client.Close()
	if err := client.SetPoolOptions(PoolOptions{EnsureIdleSession: 2}); err == nil {
		t.Fatal("SetPoolOptions succeeded on a closed client")
	}
	if client.PoolOptions() != before {
		t.Fatal("SetPoolOptions changed the options of a closed client")
	}
	time.Sleep(20 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("closed client dialed %d sessions", n)
	}
}

// Raising ensure_idle_session dials at once, not at the next check, and passes
// close together count the sessions still being dialed.
func TestSetPoolOptionsDialsImmediatelyWithoutOverCreating(t *testing.T) {
	gate := make(chan struct{})
	client, dials := poolTestClient(t, time.Hour, false, gate)
	options := client.PoolOptions()
	options.EnsureIdleSession = 3
	if err := client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	waitFor(t, "three dials", func() bool { return dials.Load() == 3 })

	// More passes while those dials are still pending must not add any.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = client.SetPoolOptions(options)
		}()
		go func() {
			defer wg.Done()
			client.maintain()
		}()
	}
	wg.Wait()
	close(gate)
	waitFor(t, "three idle sessions", func() bool { return idleCount(client) == 3 })
	waitFor(t, "no pending dials", func() bool { return pendingDials(client) == 0 })
	client.maintain()
	time.Sleep(20 * time.Millisecond)
	if n := dials.Load(); n != 3 {
		t.Fatalf("dialed %d sessions for ensure_idle_session=3", n)
	}
}

// Sessions an ensure_idle_session dial brings back after the target was
// lowered to what the pool already holds are closed rather than pooled.
func TestLoweredEnsureDropsSessionsStillDialing(t *testing.T) {
	gate := make(chan struct{})
	client, dials := poolTestClient(t, time.Hour, false, gate)
	options := client.PoolOptions()
	options.EnsureIdleSession = 2
	if err := client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	waitFor(t, "two dials", func() bool { return dials.Load() == 2 })
	options.EnsureIdleSession = 0
	if err := client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	close(gate)
	waitFor(t, "no pending dials", func() bool { return pendingDials(client) == 0 })
	if n := idleCount(client); n != 0 {
		t.Fatalf("%d idle sessions after ensure_idle_session was lowered to 0", n)
	}
	waitFor(t, "the dialed sessions to close", func() bool {
		client.sessionsLock.Lock()
		defer client.sessionsLock.Unlock()
		return len(client.sessions) == 0
	})
}

// Lowering the targets and trimming closes the idle sessions at once, and
// leaves a session carrying a stream alone.
func TestTrimIdleSessionsSparesStreams(t *testing.T) {
	client, _ := poolTestClient(t, time.Hour, false, nil)
	options := client.PoolOptions()
	options.EnsureIdleSession = 3
	options.MinIdleSession = 3
	if err := client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	waitFor(t, "three idle sessions", func() bool { return idleCount(client) == 3 })

	stream, err := client.CreateStream(context.Background())
	if err != nil {
		t.Fatalf("CreateStream: %v", err)
	}
	defer stream.Close()
	busy := stream.(*Stream).sess
	idle := idleSessions(client)
	if len(idle) != 2 {
		t.Fatalf("%d idle sessions with one stream open, want 2", len(idle))
	}

	options.EnsureIdleSession = 0
	options.MinIdleSession = 0
	if err = client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	if closed := client.TrimIdleSessions(0); closed != 2 {
		t.Fatalf("TrimIdleSessions closed %d, want 2", closed)
	}
	for _, session := range idle {
		if !session.IsClosed() {
			t.Fatalf("idle session seq=%d left open", session.seq)
		}
	}
	if busy.IsClosed() {
		t.Fatal("trim closed the session carrying a stream")
	}
	if _, err = stream.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	reply := make([]byte, 4)
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err = io.ReadFull(stream, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("echo after trim = %q, %v", reply, err)
	}
	if closed := client.TrimIdleSessions(0); closed != 0 {
		t.Fatalf("second trim closed %d", closed)
	}
}

// TrimIdleSessions keeps the sessions streams would be placed on first, and
// neither closes nor looks past a session with DNS queries in flight.
func TestTrimIdleSessionsKeepsPreferred(t *testing.T) {
	client := newLatencyClient(nil, 0, "")
	defer client.Close()
	now := time.Now()
	slow := pooledSession(t, client, 1, 50*time.Millisecond, now)
	fast := pooledSession(t, client, 2, 10*time.Millisecond, now)
	unmeasured := pooledSession(t, client, 3, 0, now)
	medium := pooledSession(t, client, 4, 30*time.Millisecond, now)

	if closed := client.TrimIdleSessions(2); closed != 2 {
		t.Fatalf("TrimIdleSessions(2) closed %d, want 2", closed)
	}
	if !slow.IsClosed() || !unmeasured.IsClosed() || fast.IsClosed() || medium.IsClosed() {
		t.Fatalf("closed slow=%v unmeasured=%v fast=%v medium=%v; want the two least preferred",
			slow.IsClosed(), unmeasured.IsClosed(), fast.IsClosed(), medium.IsClosed())
	}

	// A DNS query in flight on the less preferred session keeps it, and it
	// counts toward keep.
	medium.dnsClient = &dnsClientState{pending: map[uint32]chan dnsResult{1: make(chan dnsResult, 1)}}
	if closed := client.TrimIdleSessions(1); closed != 1 {
		t.Fatalf("TrimIdleSessions(1) closed %d, want 1", closed)
	}
	if medium.IsClosed() || !fast.IsClosed() {
		t.Fatalf("closed medium=%v fast=%v; the DNS-busy session must stay and count toward keep",
			medium.IsClosed(), fast.IsClosed())
	}
	if closed := client.TrimIdleSessions(0); closed != 0 || medium.IsClosed() {
		t.Fatalf("TrimIdleSessions(0) closed %d, medium closed=%v; a DNS-busy session is never trimmed", closed, medium.IsClosed())
	}
}

func TestDisableReuseHasNoPoolToTrim(t *testing.T) {
	client, dials := poolTestClient(t, time.Hour, true, nil)
	options := client.PoolOptions()
	options.EnsureIdleSession = 2
	options.Heartbeat = time.Minute
	if err := client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	if got := client.PoolOptions(); got != options {
		t.Fatalf("PoolOptions = %+v, want %+v", got, options)
	}
	if closed := client.TrimIdleSessions(0); closed != 0 {
		t.Fatalf("TrimIdleSessions closed %d without reuse", closed)
	}
	time.Sleep(20 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("dialed %d sessions without reuse", n)
	}
}

// A heartbeat change reaches a session already open: from zero it starts
// heartbeats, and back to zero it stops them.
func TestHeartbeatChangeReachesOpenSession(t *testing.T) {
	checkLeaks(t)
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	rawServer(t, serverConn, 0, 0)
	client := newLatencyClient(clientConn, 0, "")
	defer client.Close()

	session, err := client.createSession(context.Background())
	if err != nil {
		t.Fatalf("createSession: %v", err)
	}
	waitFor(t, "the settings sample", func() bool { return session.Latency().Samples == 1 })
	time.Sleep(50 * time.Millisecond)
	if samples := session.Latency().Samples; samples != 1 {
		t.Fatalf("%d samples with heartbeats off, want only the settings one", samples)
	}

	options := client.PoolOptions()
	options.Heartbeat = 10 * time.Millisecond
	if err = client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	waitFor(t, "heartbeat samples", func() bool { return session.Latency().Samples >= 4 })

	options.Heartbeat = 0
	if err = client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	// Let a heartbeat already sent be answered.
	time.Sleep(30 * time.Millisecond)
	stopped := session.Latency().Samples
	time.Sleep(100 * time.Millisecond)
	if samples := session.Latency().Samples; samples != stopped {
		t.Fatalf("heartbeats went on after being turned off: %d samples, then %d", stopped, samples)
	}

	// Turning them back on restarts them.
	options.Heartbeat = 10 * time.Millisecond
	if err = client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	waitFor(t, "heartbeats to resume", func() bool { return session.Latency().Samples >= stopped+3 })
	if got := time.Duration(session.heartbeat.Load()); got != 10*time.Millisecond {
		t.Fatalf("session heartbeat = %v", got)
	}
}

// A changed check interval takes effect at once, without waiting for the
// old interval to run out.
func TestCheckIntervalChangeTakesEffect(t *testing.T) {
	saved := minCheckInterval
	minCheckInterval = time.Millisecond
	t.Cleanup(func() { minCheckInterval = saved })

	client, dials := poolTestClient(t, time.Hour, false, nil)
	options := client.PoolOptions()
	options.IdleSessionCheckInterval = 20 * time.Millisecond
	if err := client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	if got := client.PoolOptions().IdleSessionCheckInterval; got != 20*time.Millisecond {
		t.Fatalf("check interval = %v", got)
	}
	// Raise the target without the pass SetPoolOptions would run, so that only
	// the ticker can act on it.
	client.optionsLock.Lock()
	raised := options
	raised.EnsureIdleSession = 1
	client.options.Store(&raised)
	client.optionsLock.Unlock()
	waitFor(t, "a maintenance pass at the new interval", func() bool { return dials.Load() == 1 })
	waitFor(t, "the pooled session", func() bool { return idleCount(client) == 1 })
}

func pendingDials(c *Client) int {
	c.idleSessionLock.Lock()
	defer c.idleSessionLock.Unlock()
	return c.ensurePending
}

// Huge lifetimes and jitters, which SetPoolOptions accepts, must not overflow
// the draw: rand.N panics on a non-positive range, and in an ensure_idle_session
// goroutine that would end the process.
func TestLifetimeDrawsDoNotOverflow(t *testing.T) {
	huge := time.Duration(math.MaxInt64)
	for _, c := range []struct{ lifetime, jitter time.Duration }{
		{time.Hour, huge},
		{huge, huge},
		{huge, time.Second},
		{huge / 2, huge / 2},
	} {
		if got := jitteredLifetime(c.lifetime, c.jitter); got < time.Second || got > 3*maxLifetime {
			t.Fatalf("jitteredLifetime(%v, %v) = %v", c.lifetime, c.jitter, got)
		}
	}
	if got := retirementLifetime(huge); got <= 0 || got > maxLifetime {
		t.Fatalf("retirementLifetime(max) = %v", got)
	}

	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	rawServer(t, serverConn, 0, 0)
	client := newLatencyClient(clientConn, 0, "")
	defer client.Close()
	options := client.PoolOptions()
	options.MaxConnectionLifetime = huge
	options.ConnectionLifetimeJitter = huge
	options.CloseAfterLifetime = huge
	if err := client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	session, err := client.createSession(context.Background())
	if err != nil {
		t.Fatalf("createSession: %v", err)
	}
	if session.maxLifetime <= 0 || !session.retireAt.After(session.createdAt) {
		t.Fatalf("maxLifetime=%v retireAt=%v createdAt=%v", session.maxLifetime, session.retireAt, session.createdAt)
	}
}

// hangingClient returns a client whose dials never complete before their
// context ends, and the number of dials still running.
func hangingClient(t *testing.T) (*Client, *atomic.Int32) {
	t.Helper()
	var running atomic.Int32
	client := NewClient(context.Background(), logger.NOP(), func(ctx context.Context) (net.Conn, error) {
		running.Add(1)
		defer running.Add(-1)
		<-ctx.Done()
		return nil, ctx.Err()
	}, testPadding(), time.Hour, time.Hour, 0, 0, 0, 0, 0, 0, 0, false, nil, "")
	t.Cleanup(func() { client.Close() })
	return client, &running
}

// Closing the client ends a hung ensure_idle_session dial.
func TestCloseCancelsEnsureDial(t *testing.T) {
	checkLeaks(t)
	client, running := hangingClient(t)
	if err := client.SetPoolOptions(PoolOptions{EnsureIdleSession: 2}); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	waitFor(t, "the dials to start", func() bool { return running.Load() == 2 })
	client.Close()
	waitFor(t, "the dials to end", func() bool { return running.Load() == 0 && pendingDials(client) == 0 })
}

// A hung ensure_idle_session dial gives its pending slot back after the dial
// timeout, so that the next pass can dial again.
func TestHungEnsureDialFreesItsSlot(t *testing.T) {
	saved := ensureDialTimeout
	ensureDialTimeout = 50 * time.Millisecond
	t.Cleanup(func() { ensureDialTimeout = saved })

	client, running := hangingClient(t)
	if err := client.SetPoolOptions(PoolOptions{EnsureIdleSession: 1}); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	if n := pendingDials(client); n != 1 {
		t.Fatalf("pending dials = %d, want 1", n)
	}
	waitFor(t, "the dial to time out", func() bool { return running.Load() == 0 && pendingDials(client) == 0 })
	client.maintain()
	if n := pendingDials(client); n != 1 {
		t.Fatalf("pending dials after the timeout = %d, want a new one", n)
	}
}
