package session

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// PoolOptions are the session options a running client can change with
// SetPoolOptions. Zero disables an option unless its comment says otherwise.
type PoolOptions struct {
	// IdleSessionCheckInterval is how often pool maintenance runs. A value of
	// 5s or less, zero included, means 30s. A change resets the maintenance
	// ticker at once, so the next pass comes one new interval after it.
	IdleSessionCheckInterval time.Duration
	// IdleSessionTimeout closes a session idle for longer than this, apart
	// from the MinIdleSession preferred ones. A value of 5s or less, zero
	// included, means 30s. Used by every maintenance pass.
	IdleSessionTimeout time.Duration
	// MinIdleSession is how many idle sessions IdleSessionTimeout leaves open.
	// Used by every maintenance pass.
	MinIdleSession int
	// MinIdleSessionForAge is how many idle sessions MaxConnectionLifetime
	// leaves open. Used by every maintenance pass.
	MinIdleSessionForAge int
	// EnsureIdleSession is how many idle sessions maintenance keeps in the
	// pool, dialing the missing ones. Sessions still being dialed count, so
	// passes close together do not dial more than the deficit.
	EnsureIdleSession int
	// EnsureIdleSessionCreateRate caps how many sessions one pass dials for
	// EnsureIdleSession.
	EnsureIdleSessionCreateRate int
	// Heartbeat is the heartbeat interval. A change applies at once to every
	// open session, starting, retuning or stopping its heartbeats, and to the
	// sessions opened later.
	Heartbeat time.Duration
	// MaxConnectionLifetime, less or more ConnectionLifetimeJitter at random,
	// is the age after which an idle session is closed, apart from the
	// MinIdleSessionForAge preferred ones. Each session draws its lifetime
	// when it opens, so a change applies to sessions opened from now on.
	MaxConnectionLifetime    time.Duration
	ConnectionLifetimeJitter time.Duration
	// CloseAfterIdle closes a session idle for longer than this, ignoring the
	// pool's protections. Used by every maintenance pass.
	CloseAfterIdle time.Duration
	// CloseAfterLifetime, less up to a tenth at random, is the age after
	// which a session is no longer handed out and closes once idle. Each
	// session draws its deadline when it opens, so a change applies to
	// sessions opened from now on.
	CloseAfterLifetime time.Duration
	// ClientMetadata is sent to the server as the "client" setting verbatim
	// when a session opens, so a change applies to sessions opened from now
	// on.
	ClientMetadata string
}

// errClientClosed is returned by SetPoolOptions after Close.
var errClientClosed = fmt.Errorf("client closed: %w", io.ErrClosedPipe)

// defaultCheckInterval replaces a check interval or idle timeout of
// minCheckInterval or less.
const defaultCheckInterval = 30 * time.Second

// minCheckInterval is a variable so that tests can run maintenance faster.
var minCheckInterval = 5 * time.Second

// normalized applies the defaults NewClient has always applied.
func (o PoolOptions) normalized() PoolOptions {
	if o.IdleSessionCheckInterval <= minCheckInterval {
		o.IdleSessionCheckInterval = defaultCheckInterval
	}
	if o.IdleSessionTimeout <= minCheckInterval {
		o.IdleSessionTimeout = defaultCheckInterval
	}
	return o
}

// validate rejects negative values.
func (o PoolOptions) validate() error {
	var errs []error
	durations := []struct {
		name  string
		value time.Duration
	}{
		{"idle_session_check_interval", o.IdleSessionCheckInterval},
		{"idle_session_timeout", o.IdleSessionTimeout},
		{"heartbeat", o.Heartbeat},
		{"max_connection_lifetime", o.MaxConnectionLifetime},
		{"connection_lifetime_jitter", o.ConnectionLifetimeJitter},
		{"close_after_idle", o.CloseAfterIdle},
		{"close_after_lifetime", o.CloseAfterLifetime},
	}
	for _, d := range durations {
		if d.value < 0 {
			errs = append(errs, fmt.Errorf("%s must not be negative: %v", d.name, d.value))
		}
	}
	counts := []struct {
		name  string
		value int
	}{
		{"min_idle_session", o.MinIdleSession},
		{"min_idle_session_for_age", o.MinIdleSessionForAge},
		{"ensure_idle_session", o.EnsureIdleSession},
		{"ensure_idle_session_create_rate", o.EnsureIdleSessionCreateRate},
	}
	for _, c := range counts {
		if c.value < 0 {
			errs = append(errs, fmt.Errorf("%s must not be negative: %d", c.name, c.value))
		}
	}
	return errors.Join(errs...)
}

// PoolOptions returns the options in effect, after the defaults NewClient and
// SetPoolOptions apply.
func (c *Client) PoolOptions() PoolOptions {
	return *c.options.Load()
}

// SetPoolOptions replaces the client's pool options while it runs. It rejects
// a negative value and changes nothing then. Otherwise it stores the options,
// moves every open session to the new heartbeat interval, resets the
// maintenance ticker when the check interval changed, and runs one maintenance
// pass (retirement, idle and age cleanup, then ensure_idle_session) before
// returning. That pass is what closes sessions a lowered IdleSessionTimeout or
// CloseAfterIdle has just expired, and starts dialing for a raised
// EnsureIdleSession; it does not wait for those dials. Lowering
// MinIdleSession or EnsureIdleSession closes nothing by itself: idle sessions
// beyond them go when they time out, or at once with TrimIdleSessions.
//
// Without session reuse there is no pool: the options are stored and the
// heartbeat applied, and no pass runs. After Close it returns an error and
// changes nothing.
func (c *Client) SetPoolOptions(options PoolOptions) error {
	if err := options.validate(); err != nil {
		return err
	}
	options = options.normalized()

	c.optionsLock.Lock()
	select {
	case <-c.die.Done():
		c.optionsLock.Unlock()
		return errClientClosed
	default:
	}
	previous := c.options.Load()
	c.options.Store(&options)
	c.optionsLock.Unlock()

	c.applyHeartbeat()
	if c.disableReuse {
		return nil
	}
	if previous.IdleSessionCheckInterval != options.IdleSessionCheckInterval {
		select {
		case c.checkIntervalChanged <- struct{}{}:
		default:
			// A reset is already pending and will read the latest interval.
		}
	}
	c.maintain()
	return nil
}

// applyHeartbeat moves every open session to the current heartbeat interval.
// It reads the interval under sessionsLock, as createSessionWith does when it
// registers a session, so that whichever runs last sets the latest value.
func (c *Client) applyHeartbeat() {
	c.sessionsLock.Lock()
	defer c.sessionsLock.Unlock()
	heartbeat := c.options.Load().Heartbeat
	for _, session := range c.sessions {
		session.setHeartbeat(heartbeat)
	}
}

// maintain runs one maintenance pass. Passes are serialised, so that one
// started by SetPoolOptions and one started by the ticker do not both act on
// the same deficit or the same expired sessions.
func (c *Client) maintain() {
	c.maintenanceLock.Lock()
	defer c.maintenanceLock.Unlock()
	select {
	case <-c.die.Done():
		return
	default:
	}
	// One snapshot for the whole pass, so that its steps never combine an
	// old setting with a new one.
	options := c.options.Load()
	c.retireCleanup(options)
	if c.suspended.Load() {
		// A suspended pool keeps nothing idle: what release did not close,
		// a DNS session whose queries have finished, goes now.
		c.trimIdleSessionsLocked(0, suspendReason)
		return
	}
	c.idleCleanup(options)
	c.ageCleanup(options)
	c.ensureIdleSessionPool(options)
}

// trimReason is the reason reported for sessions TrimIdleSessions closes, and
// for sessions an ensure_idle_session dial brings back after the target was
// lowered and the pool no longer needs them.
const trimReason = "trim"

// TrimIdleSessions closes idle sessions beyond keep at once and returns how
// many it closed. It keeps the keep most preferred idle sessions, in the order
// streams are placed on them: measured before unmeasured, then the lowest
// latency, then the newest. Sessions carrying streams are not in the idle pool
// and are never touched. An idle session with DNS queries in flight is in use:
// it is never closed and counts toward keep, as in idle cleanup. It changes no
// option, and returns 0 without session reuse.
func (c *Client) TrimIdleSessions(keep int) int {
	if c.disableReuse {
		return 0
	}
	c.maintenanceLock.Lock()
	defer c.maintenanceLock.Unlock()
	return c.trimIdleSessionsLocked(keep, trimReason)
}

// trimIdleSessionsLocked is TrimIdleSessions with maintenanceLock held,
// reporting the closed sessions with reason.
func (c *Client) trimIdleSessionsLocked(keep int, reason string) int {
	keep = max(keep, 0)
	type candidate struct {
		session *Session
		key     uint64
		latency Latency
		idleFor time.Duration
	}
	var candidates []candidate
	busy := 0
	now := time.Now()

	c.idleSessionLock.Lock()
	current := c.idleSession.Len()
	for it := c.idleSession.Iterate(); it.IsNotEnd(); it.MoveToNext() {
		session := it.Value()
		switch {
		case session.IsClosed():
			// Its dieHook removes it shortly.
		case session.dnsInUse():
			busy++
		case session.keptIdle && now.Before(session.keptUntil):
			// Kept by ContextWithKeepSession for the stream about to follow.
			busy++
		default:
			candidates = append(candidates, candidate{session, it.Key(), session.Latency(), now.Sub(session.idleSince)})
		}
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		return comparePreference(a.session.seq, a.latency, b.session.seq, b.latency)
	})
	kept := min(max(keep-busy, 0), len(candidates))
	closing := candidates[kept:]
	claimed := closing[:0]
	for _, s := range closing {
		// A DNS query can still have taken a slot since dnsInUse; claiming
		// shuts the slots so that none takes one before the session closes.
		if !s.session.claimIdleClose() {
			busy++
			continue
		}
		c.idleSession.Remove(s.key)
		claimed = append(claimed, s)
	}
	closing = claimed
	c.idleSessionLock.Unlock()

	if len(closing) == 0 {
		return 0
	}
	c.logger.Debug(fmt.Sprintf("[Trim] Closing %d idle sessions (reason=%s, keep=%d, current=%d, busy with DNS=%d)",
		len(closing), reason, keep, current, busy))
	for i, s := range closing {
		age := now.Sub(s.session.createdAt)
		c.logger.Debug(fmt.Sprintf("[Trim] Closing session #%d (seq=%d, age=%v, idle=%v, latency=%v, samples=%d)",
			i+1, s.session.seq, age, s.idleFor, s.latency.Smoothed, s.latency.Samples))
		if c.metricsCallback != nil {
			c.metricsCallback.SessionClosed(reason, age.Seconds())
		}
		s.session.Close()
	}
	c.updatePoolMetrics()
	return len(closing)
}

// keptIdleGrace is how long a suspended pool keeps a session pooled by
// ContextWithKeepSession for the stream expected to follow.
const keptIdleGrace = 10 * time.Second

// suspendReason is the reason reported for sessions closed because the pool
// is suspended.
const suspendReason = "suspend"

// SetIdleSuspended suspends or resumes the idle pool and returns how many idle
// sessions it closed.
//
// While suspended the client keeps no session idle: suspending closes every
// idle session at once, a session whose last stream or probe ends is closed
// instead of pooled, an ensure_idle_session dial that completes is closed, and
// maintenance only retires sessions and closes the idle ones, dialing nothing
// for ensure_idle_session. Streams still open as usual, on a new session, and
// sessions carrying them are never touched. A session with DNS queries in
// flight is not closed: it stays pooled until the last of them ends, and is
// closed then.
//
// Resuming runs one maintenance pass, which starts dialing for
// ensure_idle_session. The pool options are left as they are throughout, so
// PoolOptions and SetPoolOptions work the same while suspended. Without
// session reuse there is no pool and it only records the state.
func (c *Client) SetIdleSuspended(suspended bool) int {
	if c.disableReuse {
		c.suspended.Store(suspended)
		return 0
	}
	// The flag changes under maintenanceLock, so that a suspend's trim and
	// a resume's pass cannot run against each other's state.
	c.maintenanceLock.Lock()
	previous := c.suspended.Swap(suspended)
	closed := 0
	if suspended {
		closed = c.trimIdleSessionsLocked(0, suspendReason)
	} else if previous {
		// Sessions kept for a URL test are ordinary idle ones again.
		c.idleSessionLock.Lock()
		for it := c.idleSession.Iterate(); it.IsNotEnd(); it.MoveToNext() {
			it.Value().keptIdle = false
		}
		c.idleSessionLock.Unlock()
	}
	c.maintenanceLock.Unlock()
	if !suspended && previous {
		c.maintain()
	}
	return closed
}

// trimSuspended closes the idle sessions while the pool is suspended.
func (c *Client) trimSuspended() {
	c.maintenanceLock.Lock()
	defer c.maintenanceLock.Unlock()
	if c.suspended.Load() {
		c.trimIdleSessionsLocked(0, suspendReason)
	}
}

// errIdleSuspended fails an ensure_idle_session dial that the pool was
// suspended before.
var errIdleSuspended = errors.New("idle pool suspended")

// IdleSuspended reports whether the idle pool is suspended.
func (c *Client) IdleSuspended() bool {
	return c.suspended.Load()
}
