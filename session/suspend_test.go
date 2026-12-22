package session

import (
	"context"
	"io"
	"math"
	"testing"
	"time"
)

func openSessions(c *Client) int {
	c.sessionsLock.Lock()
	defer c.sessionsLock.Unlock()
	return len(c.sessions)
}

func echo(t *testing.T, stream io.ReadWriter) {
	t.Helper()
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(stream, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("echo = %q, %v", reply, err)
	}
}

// Suspending closes the idle sessions, leaves a session carrying a stream
// alone until the stream ends, and stops ensure_idle_session from dialing;
// resuming refills the pool.
func TestSetIdleSuspended(t *testing.T) {
	client, dials := poolTestClient(t, time.Hour, false, nil)
	options := client.PoolOptions()
	options.EnsureIdleSession = 2
	options.MinIdleSession = 2
	if err := client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	waitFor(t, "two idle sessions", func() bool { return idleCount(client) == 2 })

	stream, err := client.CreateStream(context.Background())
	if err != nil {
		t.Fatalf("CreateStream: %v", err)
	}
	busy := stream.(*Stream).sess
	if closed := client.SetIdleSuspended(true); closed != 1 {
		t.Fatalf("SetIdleSuspended(true) closed %d, want 1", closed)
	}
	if !client.IdleSuspended() {
		t.Fatal("IdleSuspended is false after suspending")
	}
	if busy.IsClosed() {
		t.Fatal("suspending closed the session carrying a stream")
	}
	echo(t, stream)

	// Maintenance while suspended dials nothing for ensure_idle_session.
	before := dials.Load()
	client.maintain()
	time.Sleep(20 * time.Millisecond)
	if n := dials.Load(); n != before {
		t.Fatalf("maintenance dialed %d sessions while suspended", n-before)
	}
	if got := client.PoolOptions(); got != options.normalized() {
		t.Fatalf("PoolOptions changed while suspended: %+v", got)
	}

	// A new stream still opens, and its session closes when it ends.
	second, err := client.CreateStream(context.Background())
	if err != nil {
		t.Fatalf("CreateStream while suspended: %v", err)
	}
	echo(t, second)
	secondSession := second.(*Stream).sess
	_ = second.Close()
	_ = stream.Close()
	waitFor(t, "released sessions to close", func() bool {
		return busy.IsClosed() && secondSession.IsClosed()
	})
	if n := idleCount(client); n != 0 {
		t.Fatalf("%d idle sessions while suspended", n)
	}
	waitFor(t, "no open sessions", func() bool { return openSessions(client) == 0 })

	if closed := client.SetIdleSuspended(false); closed != 0 {
		t.Fatalf("SetIdleSuspended(false) closed %d", closed)
	}
	waitFor(t, "the pool to refill", func() bool { return idleCount(client) == 2 })
}

// A session an ensure_idle_session dial brings back after the pool was
// suspended is closed rather than pooled.
func TestSuspendDropsSessionsStillDialing(t *testing.T) {
	gate := make(chan struct{})
	client, dials := poolTestClient(t, time.Hour, false, gate)
	options := client.PoolOptions()
	options.EnsureIdleSession = 2
	if err := client.SetPoolOptions(options); err != nil {
		t.Fatalf("SetPoolOptions: %v", err)
	}
	waitFor(t, "two dials", func() bool { return dials.Load() == 2 })
	client.SetIdleSuspended(true)
	close(gate)
	waitFor(t, "no pending dials", func() bool { return pendingDials(client) == 0 })
	if n := idleCount(client); n != 0 {
		t.Fatalf("%d idle sessions after suspending", n)
	}
	waitFor(t, "the dialed sessions to close", func() bool { return openSessions(client) == 0 })
}

func TestSuspendWithoutReuse(t *testing.T) {
	client, _ := poolTestClient(t, time.Hour, true, nil)
	if closed := client.SetIdleSuspended(true); closed != 0 {
		t.Fatalf("SetIdleSuspended closed %d without reuse", closed)
	}
	if !client.IdleSuspended() {
		t.Fatal("state not recorded without reuse")
	}
}

// A released session with DNS queries in flight stays pooled while suspended,
// and goes when the last query gives its slot back.
func TestSuspendKeepsDNSBusySessionUntilDone(t *testing.T) {
	client := newLatencyClient(nil, 0, "")
	defer client.Close()
	session := pooledSession(t, client, 1, 0, time.Now())
	pending := &dnsClientState{pending: map[uint32]chan dnsResult{1: make(chan dnsResult, 1)}, ready: make(chan struct{})}
	session.dnsClient = pending
	session.dnsUsers.Store(1)
	if closed := client.SetIdleSuspended(true); closed != 0 || session.IsClosed() {
		t.Fatalf("suspending closed %d, session closed=%v; a DNS-busy session must stay", closed, session.IsClosed())
	}
	client.idleSessionLock.Lock()
	client.idleSession.Remove(math.MaxUint64 - session.seq)
	client.idleSessionLock.Unlock()
	client.releaseSession(session)
	if session.IsClosed() || idleCount(client) != 1 {
		t.Fatalf("release closed a session with DNS in flight (closed=%v idle=%d)", session.IsClosed(), idleCount(client))
	}
	pending.pendingLock.Lock()
	delete(pending.pending, 1)
	pending.pendingLock.Unlock()
	client.releaseDNS(session)
	waitFor(t, "the session to close after its DNS query", session.IsClosed)
}

// A suspended pool hands out no idle session, not even one it keeps for a
// DNS query in flight, and a slot taken by a query that has not registered
// its request yet counts as in use.
func TestSuspendedPoolIsNotReused(t *testing.T) {
	client, _ := poolTestClient(t, time.Hour, false, nil)
	kept := pooledSession(t, client, 1000, 0, time.Now())
	kept.dnsUsers.Store(1)
	if closed := client.SetIdleSuspended(true); closed != 0 || kept.IsClosed() {
		t.Fatalf("suspending closed %d, kept closed=%v; a slot taken for DNS is in use", closed, kept.IsClosed())
	}
	stream, err := client.CreateStream(context.Background())
	if err != nil {
		t.Fatalf("CreateStream: %v", err)
	}
	defer stream.Close()
	if stream.(*Stream).sess == kept {
		t.Fatal("a suspended pool reused an idle session")
	}
	echo(t, stream)
	// A parked slot, held by a query whose caller gave up, does not keep it.
	kept.dnsParked.Store(1)
	if closed := client.TrimIdleSessions(0); closed != 1 || !kept.IsClosed() {
		t.Fatalf("trim closed %d, kept closed=%v; only parked slots remain", closed, kept.IsClosed())
	}
}

// A suspended pool reports no idle latency.
func TestSuspendedPoolReportsNoIdleLatency(t *testing.T) {
	client := newLatencyClient(nil, 0, "")
	defer client.Close()
	session := pooledSession(t, client, 1, 10*time.Millisecond, time.Now())
	session.dnsUsers.Store(1)
	if _, ok := client.IdleLatency(); !ok {
		t.Fatal("no idle latency before suspending")
	}
	client.SetIdleSuspended(true)
	if _, ok := client.IdleLatency(); ok {
		t.Fatal("a suspended pool reported an idle latency")
	}
}

// A stream opened with ContextWithKeepSession keeps its session for the next
// stream while suspended, which takes it and closes it when it ends; a kept
// session no stream takes is closed once keptIdleGrace has passed.
func TestSuspendedKeepSession(t *testing.T) {
	client, dials := poolTestClient(t, time.Hour, false, nil)
	client.SetIdleSuspended(true)

	warm, err := client.CreateStream(ContextWithKeepSession(context.Background()))
	if err != nil {
		t.Fatalf("CreateStream: %v", err)
	}
	echo(t, warm)
	kept := warm.(*Stream).sess
	_ = warm.Close()
	waitFor(t, "kept session pooled", func() bool { return idleCount(client) == 1 })
	if kept.IsClosed() {
		t.Fatal("kept session closed")
	}
	client.maintain()
	if kept.IsClosed() {
		t.Fatal("maintenance closed a session within keptIdleGrace")
	}

	before := dials.Load()
	timed, err := client.CreateStream(context.Background())
	if err != nil {
		t.Fatalf("CreateStream: %v", err)
	}
	if timed.(*Stream).sess != kept || dials.Load() != before {
		t.Fatal("the stream after a kept one did not reuse its session")
	}
	echo(t, timed)
	_ = timed.Close()
	waitFor(t, "session closed after the timed stream", kept.IsClosed)

	// A kept session left unused goes after the grace.
	warm, err = client.CreateStream(ContextWithKeepSession(context.Background()))
	if err != nil {
		t.Fatalf("CreateStream: %v", err)
	}
	stale := warm.(*Stream).sess
	_ = warm.Close()
	waitFor(t, "kept session pooled", func() bool { return idleCount(client) == 1 })
	client.idleSessionLock.Lock()
	stale.keptUntil = time.Now()
	client.idleSessionLock.Unlock()
	client.maintain()
	waitFor(t, "stale kept session closed", stale.IsClosed)
}

// Without suspension a kept session is an ordinary idle session.
func TestKeepSessionWithoutSuspend(t *testing.T) {
	client, _ := poolTestClient(t, time.Hour, false, nil)
	warm, err := client.CreateStream(ContextWithKeepSession(context.Background()))
	if err != nil {
		t.Fatalf("CreateStream: %v", err)
	}
	_ = warm.Close()
	waitFor(t, "session pooled", func() bool { return idleCount(client) == 1 })
	if closed := client.SetIdleSuspended(true); closed != 1 {
		t.Fatalf("SetIdleSuspended(true) closed %d, want 1", closed)
	}
}

// claimIdleClose refuses a session with a live DNS slot, takes one whose only
// slots are parked, and shuts the slots once it has.
func TestClaimIdleClose(t *testing.T) {
	s := &Session{}
	if !s.acquireDNS() {
		t.Fatal("acquireDNS failed")
	}
	if s.claimIdleClose() {
		t.Fatal("claimed a session with a live DNS slot")
	}
	s.dnsParked.Add(1)
	if !s.claimIdleClose() {
		t.Fatal("did not claim a session whose only slot is parked")
	}
	if s.acquireDNS() {
		t.Fatal("acquired a DNS slot on a claimed session")
	}
	if s.claimIdleClose() {
		t.Fatal("claimed a session twice")
	}
}

// A parked slot given back after its session was claimed leaves the slots
// shut instead of wrapping the closing mark around.
func TestClaimedSessionSlotsStayShut(t *testing.T) {
	client := &Client{}
	s := &Session{}
	if !s.acquireDNS() {
		t.Fatal("acquireDNS failed")
	}
	s.dnsParked.Add(1)
	if !s.claimIdleClose() {
		t.Fatal("did not claim")
	}
	s.dnsParked.Add(-1)
	client.releaseDNS(s)
	if n := s.dnsUsers.Load(); n >= 0 {
		t.Fatalf("dnsUsers = %d after release on a claimed session, want negative", n)
	}
	if s.acquireDNS() || s.dnsInUse() {
		t.Fatal("a claimed session took a slot or reads as in use")
	}
}

// A kept session past keptIdleGrace is not handed out.
func TestStaleKeptSessionIsNotReused(t *testing.T) {
	client, dials := poolTestClient(t, time.Hour, false, nil)
	client.SetIdleSuspended(true)
	warm, err := client.CreateStream(ContextWithKeepSession(context.Background()))
	if err != nil {
		t.Fatalf("CreateStream: %v", err)
	}
	kept := warm.(*Stream).sess
	_ = warm.Close()
	waitFor(t, "kept session pooled", func() bool { return idleCount(client) == 1 })
	client.idleSessionLock.Lock()
	kept.keptUntil = time.Now()
	client.idleSessionLock.Unlock()
	before := dials.Load()
	next, err := client.CreateStream(context.Background())
	if err != nil {
		t.Fatalf("CreateStream: %v", err)
	}
	defer next.Close()
	if next.(*Stream).sess == kept || dials.Load() == before {
		t.Fatal("a stale kept session was reused")
	}
}
