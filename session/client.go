package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	stdatomic "sync/atomic"
	"time"

	"github.com/anytls/sing-anytls/internal/skiplist"
	"github.com/anytls/sing-anytls/padding"
	"github.com/anytls/sing-anytls/util"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/logger"
)

type Client struct {
	die       context.Context
	dieCancel context.CancelFunc

	dialOut util.DialOutFunc

	sessionCounter atomic.Uint64

	idleSession     *skiplist.SkipList[uint64, *Session]
	idleSessionLock sync.Mutex

	sessions     map[uint64]*Session
	sessionsLock sync.Mutex

	// dnsDialing is the session dial a DNS query started and that the other
	// queries finding no session wait for, nil when none is running. It is
	// protected by dnsDialLock.
	dnsDialing  *dnsDial
	dnsDialLock sync.Mutex
	// dnsDialActive is set while dnsDialing is not nil, so that a query
	// giving back a DNS slot only takes dnsDialLock when a dial runs.
	dnsDialActive atomic.Bool

	padding *atomic.TypedValue[*padding.PaddingFactory]

	// options holds the pool options. The PoolOptions it points to is never
	// modified: writers, serialised by optionsLock, store a new one, and every
	// reader loads it, so options can change while the client runs.
	options     stdatomic.Pointer[PoolOptions]
	optionsLock sync.Mutex
	// checkIntervalChanged wakes the maintenance goroutine to reset its
	// ticker to the current check interval; it holds at most one wakeup.
	checkIntervalChanged chan struct{}
	// maintenanceLock serialises maintenance passes and TrimIdleSessions.
	maintenanceLock sync.Mutex
	// ensurePending counts the sessions ensure_idle_session is dialing, which
	// the next pass counts toward the target. It is protected by
	// idleSessionLock, and a dial leaves it in the same critical section that
	// pools its session, so idle plus pending never counts a session twice or
	// not at all.
	ensurePending int
	disableReuse  bool
	// suspended is set by SetIdleSuspended. It is read under idleSessionLock
	// wherever a session enters the pool, so that a session pooled before
	// SetIdleSuspended(true) is seen by the trim that follows it.
	suspended stdatomic.Bool

	logger          logger.Logger
	metricsCallback MetricsCallback

	statsHandler  atomic.TypedValue[StatsHandler]
	selectHandler atomic.TypedValue[SelectHandler]
}

// SelectHandler is told which session a new stream was placed on. It is
// called from CreateStream with the caller's context and must not block.
type SelectHandler func(ctx context.Context, info SessionInfo)

// SessionInfo describes the session a stream was placed on, as it was when
// the stream opened.
type SessionInfo struct {
	// Seq numbers the client's sessions from 1.
	Seq uint64
	// Reused is true when the session came from the idle pool, false when it
	// was dialed for this stream.
	Reused bool
	// IdleFor is how long a reused session sat in the pool.
	IdleFor time.Duration
	Latency Latency
	// Streams counts the streams opened on the session, this one included.
	Streams   uint64
	CreatedAt time.Time
	// MaxLifetime is the session's max_connection_lifetime with jitter, and
	// ExpiresAt the time it is reached; both are zero without a limit. An
	// expired session is still used until age cleanup finds it idle.
	MaxLifetime time.Duration
	ExpiresAt   time.Time
	// RetireAt is when the session stops being reused under
	// close_after_lifetime, or zero without that limit.
	RetireAt time.Time
	// IdleSessions and TotalSessions describe the pool after the pick.
	IdleSessions  int
	TotalSessions int
}

// Age is how long the session has existed at now.
func (i SessionInfo) Age(now time.Time) time.Duration {
	return now.Sub(i.CreatedAt)
}

// LifetimeLeft is the time until ExpiresAt, negative once it has passed, and
// false without a lifetime limit.
func (i SessionInfo) LifetimeLeft(now time.Time) (time.Duration, bool) {
	if i.ExpiresAt.IsZero() {
		return 0, false
	}
	return i.ExpiresAt.Sub(now), true
}

// SetSessionRetirement sets two limits applied to every session regardless
// of min_idle_session, ensure_idle_session and min_idle_session_for_age:
// a session idle for longer than closeAfterIdle is closed, and a session older
// than closeAfterLifetime, less up to a tenth of it at random, is no longer
// handed out and closes once it is idle. Retirement never interrupts a stream.
// Zero disables a limit. It is safe to call at any time and changes these two
// options as SetPoolOptions would, without validation or a maintenance pass.
func (c *Client) SetSessionRetirement(closeAfterIdle, closeAfterLifetime time.Duration) {
	c.optionsLock.Lock()
	defer c.optionsLock.Unlock()
	options := *c.options.Load()
	options.CloseAfterIdle = closeAfterIdle
	options.CloseAfterLifetime = closeAfterLifetime
	c.options.Store(&options)
}

// SetSelectHandler reports every stream's session to handler from now on.
func (c *Client) SetSelectHandler(handler SelectHandler) {
	c.selectHandler.Store(handler)
}

// SetStatsHandler makes sessions opened from now on ask the server for its
// statistics and deliver them to handler. Sessions already open are not
// affected.
func (c *Client) SetStatsHandler(handler StatsHandler) {
	c.statsHandler.Store(handler)
}

func NewClient(ctx context.Context, logger logger.Logger, dialOut util.DialOutFunc,
	_padding *atomic.TypedValue[*padding.PaddingFactory], idleSessionCheckInterval, idleSessionTimeout, maxConnectionLifetime, connectionLifetimeJitter time.Duration, minIdleSession, minIdleSessionForAge, ensureIdleSession, ensureIdleSessionCreateRate int, heartbeat time.Duration, disableReuse bool, metricsCallback MetricsCallback, clientMetadata string,
) *Client {
	c := &Client{
		sessions:             make(map[uint64]*Session),
		dialOut:              dialOut,
		padding:              _padding,
		checkIntervalChanged: make(chan struct{}, 1),
		disableReuse:         disableReuse,
		logger:               logger,
		metricsCallback:      metricsCallback,
	}
	options := PoolOptions{
		IdleSessionCheckInterval:    idleSessionCheckInterval,
		IdleSessionTimeout:          idleSessionTimeout,
		MinIdleSession:              minIdleSession,
		MinIdleSessionForAge:        minIdleSessionForAge,
		EnsureIdleSession:           ensureIdleSession,
		EnsureIdleSessionCreateRate: ensureIdleSessionCreateRate,
		Heartbeat:                   heartbeat,
		MaxConnectionLifetime:       maxConnectionLifetime,
		ConnectionLifetimeJitter:    connectionLifetimeJitter,
		ClientMetadata:              clientMetadata,
	}.normalized()
	c.options.Store(&options)
	c.die, c.dieCancel = context.WithCancel(ctx)
	c.idleSession = skiplist.NewSkipList[uint64, *Session]()
	if !c.disableReuse {
		go func() {
			// Wait on the ticker and on close together, so that closing the
			// client stops this goroutine at once rather than after the next
			// check interval.
			ticker := time.NewTicker(c.options.Load().IdleSessionCheckInterval)
			defer ticker.Stop()
			for {
				select {
				case <-c.die.Done():
					return
				case <-c.checkIntervalChanged:
					ticker.Reset(c.options.Load().IdleSessionCheckInterval)
					continue
				case <-ticker.C:
				}
				c.maintain()
			}
		}()
	}
	return c
}

func (c *Client) CreateStream(ctx context.Context) (net.Conn, error) {
	select {
	case <-c.die.Done():
		return nil, io.ErrClosedPipe
	default:
	}

	var session *Session
	var stream *Stream
	var err error

	sessionCreated := false
	var idleFor time.Duration
	keep := keepSessionFromContext(ctx)
	if !c.disableReuse {
		session, idleFor = c.getIdleSessionFor()
	}
	if session == nil {
		session, err = c.createSession(ctx)
		sessionCreated = true
	}
	if session == nil {
		if c.metricsCallback != nil {
			c.metricsCallback.StreamError()
		}
		return nil, fmt.Errorf("failed to create session: %w", err)
	}

	// Report session creation for on-demand sessions
	if sessionCreated && c.metricsCallback != nil {
		c.metricsCallback.SessionCreated("demand")
		c.updatePoolMetrics()
	}

	// The hook is attached before the SYN goes out: a server that refuses the
	// stream at once closes it from recvLoop before openStream returns.
	dieHook := func() {
		// Report stream closed
		if c.metricsCallback != nil {
			c.metricsCallback.StreamClosed()
		}

		c.releaseSessionKeep(session, keep)
	}

	stream, err = session.openStream(dieHook)
	if err != nil {
		session.Close()
		if c.metricsCallback != nil {
			c.metricsCallback.StreamError()
		}
		return nil, fmt.Errorf("failed to create stream: %w", err)
	}

	streams := session.streamsOpened.Add(1)

	// Report stream opened
	if c.metricsCallback != nil {
		c.metricsCallback.StreamOpened()
	}
	if handler := c.selectHandler.Load(); handler != nil {
		handler(ctx, c.sessionInfo(session, !sessionCreated, idleFor, streams))
	}

	return stream, nil
}

// releaseSession returns a session that a stream or a probe held to the idle
// pool, or closes it when it is not to be reused.
func (c *Client) releaseSession(session *Session) {
	c.releaseSessionKeep(session, false)
}

// releaseSessionKeep is releaseSession for a stream opened with a context from
// ContextWithKeepSession when keep is true: a suspended pool then keeps the
// session for the next stream, see ContextWithKeepSession.
func (c *Client) releaseSessionKeep(session *Session, keep bool) {
	if session.IsClosed() {
		return
	}
	if c.disableReuse {
		session.Close()
		return
	}
	if session.retired(time.Now()) && session.claimIdleClose() {
		// Its user was the only thing keeping a retired session open. One
		// still carrying a DNS query is pooled, and retires once that ends.
		c.closeRetired(session, retireReasonLifetime, "its stream ended")
		return
	}
	if failures := session.handshakeFailures.Load(); failures >= maxHandshakeFailures {
		// A server that refuses every stream on a session while the session
		// itself stays up, as a server instance closed under a live
		// connection does, would otherwise keep it in the pool for good:
		// each refusal returns it there as freshly idle.
		c.closeRetired(session, retireReasonHandshakeFailures, fmt.Sprintf("%d streams refused in a row", failures))
		return
	}

	select {
	case <-c.die.Done():
		// Now client has been closed
		session.Close()
	default:
		c.idleSessionLock.Lock()
		if session.IsClosed() {
			// Closed meanwhile; its dieHook already ran and would not
			// take it out of the pool again.
			c.idleSessionLock.Unlock()
			return
		}
		// A session with DNS queries in flight stays pooled; the last of
		// them trims it, see releaseDNS.
		session.keptIdle = false
		if c.suspended.Load() && keep {
			session.keptIdle = true
			// Its own deadline, which DNS use of the session does not
			// move; closed then if no stream took it, as when the
			// warm-up it carried failed, whatever the maintenance
			// interval.
			session.keptUntil = time.Now().Add(keptIdleGrace)
			time.AfterFunc(keptIdleGrace+time.Millisecond, c.trimSuspended)
		} else if c.suspended.Load() && session.claimIdleClose() {
			c.idleSessionLock.Unlock()
			c.logger.Debug(fmt.Sprintf("[Suspend] Closing session (seq=%d): its user ended while the pool is suspended", session.seq))
			if c.metricsCallback != nil {
				c.metricsCallback.SessionClosed(suspendReason, time.Since(session.createdAt).Seconds())
			}
			session.Close()
			c.updatePoolMetrics()
			return
		}
		session.idleSince = time.Now()
		c.idleSession.Insert(math.MaxUint64-session.seq, session)
		c.idleSessionLock.Unlock()

		// Update pool metrics when session becomes idle
		c.updatePoolMetrics()
	}
}

// IdleLatency returns the smoothed latency of the session the next stream
// would be placed on: the lowest among measured idle sessions. It returns false
// when no idle session has been measured, in which case the next stream would
// take an unmeasured session or dial a new one.
func (c *Client) IdleLatency() (time.Duration, bool) {
	c.idleSessionLock.Lock()
	defer c.idleSessionLock.Unlock()
	if c.suspended.Load() {
		// A suspended pool hands out no idle session.
		return 0, false
	}
	var best time.Duration
	found := false
	now := time.Now()
	for it := c.idleSession.Iterate(); it.IsNotEnd(); it.MoveToNext() {
		session := it.Value()
		if session.IsClosed() || session.retired(now) {
			continue
		}
		latency := session.Latency()
		if latency.Samples == 0 {
			continue
		}
		if !found || latency.Smoothed < best {
			best, found = latency.Smoothed, true
		}
	}
	return best, found
}

// getIdleSession takes the preferred idle session out of the pool: the one
// with the lowest measured latency, or the newest when none is measured.
func (c *Client) getIdleSession() *Session {
	session, _ := c.getIdleSessionFor()
	return session
}

// getIdleSessionFor is getIdleSession that also returns how long the session
// sat in the pool, read under idleSessionLock, which guards idleSince.
func (c *Client) getIdleSessionFor() (idle *Session, idleFor time.Duration) {
	c.idleSessionLock.Lock()
	// Read under the lock, so that once SetIdleSuspended has returned only
	// a session kept by ContextWithKeepSession is handed out.
	suspended := c.suspended.Load()
	var idleKey uint64
	type retiredSession struct {
		session *Session
		idleFor time.Duration
	}
	var retired []retiredSession
	now := time.Now()
	for it := c.idleSession.Iterate(); it.IsNotEnd(); it.MoveToNext() {
		session := it.Value()
		// A closed session is removed by its dieHook shortly; never hand it out.
		if session.IsClosed() {
			continue
		}
		if suspended && (!session.keptIdle || !now.Before(session.keptUntil)) {
			continue
		}
		if session.retired(now) {
			if session.claimIdleClose() {
				retired = append(retired, retiredSession{session, now.Sub(session.idleSince)})
			}
			continue
		}
		if idle == nil || preferred(session, idle) {
			idle, idleKey = session, it.Key()
		}
	}
	if idle != nil {
		c.idleSession.Remove(idleKey)
		idleFor = now.Sub(idle.idleSince)
		idle.keptIdle = false
	}
	for _, r := range retired {
		c.idleSession.Remove(math.MaxUint64 - r.session.seq)
	}
	idleCount := c.idleSession.Len()
	c.idleSessionLock.Unlock()
	for _, r := range retired {
		c.closeRetired(r.session, retireReasonLifetime, "idle "+r.idleFor.String())
	}
	if idle != nil {
		latency := idle.Latency()
		c.logger.Trace(fmt.Sprintf("[Pool] Picked session seq=%d (srtt=%v, samples=%d, idle left=%d)",
			idle.seq, latency.Smoothed, latency.Samples, idleCount))
	}
	return
}

// preferred reports whether a should be handed out before b. A measured
// session comes before an unmeasured one, then the lower smoothed latency, and
// between equals the newer session, which is the order without measurements.
func preferred(a, b *Session) bool {
	return comparePreference(a.seq, a.Latency(), b.seq, b.Latency()) < 0
}

// comparePreference orders sessions from most to least preferred.
func comparePreference(aSeq uint64, a Latency, bSeq uint64, b Latency) int {
	aMeasured, bMeasured := a.Samples > 0, b.Samples > 0
	switch {
	case aMeasured != bMeasured:
		if aMeasured {
			return -1
		}
		return 1
	case aMeasured && a.Smoothed != b.Smoothed:
		if a.Smoothed < b.Smoothed {
			return -1
		}
		return 1
	case aSeq > bSeq:
		return -1
	case aSeq < bSeq:
		return 1
	default:
		return 0
	}
}

func (c *Client) sessionInfo(session *Session, reused bool, idleFor time.Duration, streams uint64) SessionInfo {
	info := SessionInfo{
		Seq:         session.seq,
		Reused:      reused,
		IdleFor:     idleFor,
		Latency:     session.Latency(),
		Streams:     streams,
		CreatedAt:   session.createdAt,
		MaxLifetime: session.maxLifetime,
		RetireAt:    session.retireAt,
	}
	if session.maxLifetime > 0 {
		info.ExpiresAt = session.createdAt.Add(session.maxLifetime)
	}
	c.idleSessionLock.Lock()
	info.IdleSessions = c.idleSession.Len()
	c.idleSessionLock.Unlock()
	c.sessionsLock.Lock()
	info.TotalSessions = len(c.sessions)
	c.sessionsLock.Unlock()
	return info
}

func (c *Client) createSession(ctx context.Context) (*Session, error) {
	return c.createSessionWith(ctx, nil)
}

// createSessionWith is createSession that calls prepare, when not nil, on the
// new session before any other goroutine can find it.
func (c *Client) createSessionWith(ctx context.Context, prepare func(*Session)) (*Session, error) {
	underlying, err := c.dialOut(ctx)
	if err != nil {
		return nil, err
	}

	options := c.options.Load()
	session := NewClientSession(underlying, c.padding, c.logger, options.Heartbeat, options.ClientMetadata)
	session.seq = c.sessionCounter.Add(1)
	session.statsHandler = c.statsHandler.Load()
	session.createdAt = time.Now()
	if options.CloseAfterLifetime > 0 {
		session.retireAt = session.createdAt.Add(retirementLifetime(options.CloseAfterLifetime))
	}

	if options.MaxConnectionLifetime > 0 {
		session.maxLifetime = jitteredLifetime(options.MaxConnectionLifetime, options.ConnectionLifetimeJitter)
	}

	if prepare != nil {
		prepare(session)
	}

	session.dieHook = func() {
		if !c.disableReuse {
			c.idleSessionLock.Lock()
			c.idleSession.Remove(math.MaxUint64 - session.seq)
			c.idleSessionLock.Unlock()
		}

		c.sessionsLock.Lock()
		delete(c.sessions, session.seq)
		c.sessionsLock.Unlock()
	}

	c.sessionsLock.Lock()
	select {
	case <-c.die.Done():
		// The client closed while this session was being dialed, after Close
		// took its snapshot of sessions, so nothing else would close it.
		c.sessionsLock.Unlock()
		session.Close()
		return nil, io.ErrClosedPipe
	default:
	}
	c.sessions[session.seq] = session
	// The heartbeat may have changed during the dial; applyHeartbeat reads it
	// under the same lock, so either it finds this session or this reads its
	// value.
	session.setHeartbeat(c.options.Load().Heartbeat)
	c.sessionsLock.Unlock()

	session.Run()
	return session, nil
}

// updatePoolMetrics reports current pool status to metrics callback
func (c *Client) updatePoolMetrics() {
	if c.metricsCallback == nil {
		return
	}

	c.idleSessionLock.Lock()
	idleCount := c.idleSession.Len()
	c.idleSessionLock.Unlock()

	c.sessionsLock.Lock()
	totalCount := len(c.sessions)
	c.sessionsLock.Unlock()

	activeCount := totalCount - idleCount
	c.metricsCallback.SessionPoolUpdate(idleCount, activeCount, totalCount)
}

func (c *Client) Close() error {
	c.dieCancel()

	c.sessionsLock.Lock()
	sessionToClose := make([]*Session, 0, len(c.sessions))
	for _, session := range c.sessions {
		sessionToClose = append(sessionToClose, session)
	}
	c.sessions = make(map[uint64]*Session)
	c.sessionsLock.Unlock()

	for _, session := range sessionToClose {
		session.Close()
	}

	return nil
}

func (c *Client) idleCleanup(options *PoolOptions) {
	c.idleCleanupExpTime(options, time.Now().Add(-options.IdleSessionTimeout))
}

func (c *Client) idleCleanupExpTime(options *PoolOptions, expTime time.Time) {
	now := time.Now()

	type sessionInfo struct {
		session   *Session
		key       uint64
		idleSince time.Time
		idleTime  time.Duration
		latency   Latency
	}
	var expired []sessionInfo
	activeCount := 0

	c.idleSessionLock.Lock()
	currentIdleCount := c.idleSession.Len()
	for it := c.idleSession.Iterate(); it.IsNotEnd(); it.MoveToNext() {
		session := it.Value()
		if !session.idleSince.Before(expTime) || session.dnsBusy() {
			// A session with DNS queries in flight is in use.
			activeCount++
			continue
		}
		expired = append(expired, sessionInfo{
			session:   session,
			key:       it.Key(),
			idleSince: session.idleSince,
			idleTime:  now.Sub(session.idleSince),
			latency:   session.Latency(),
		})
	}

	// min_idle_session keeps the preferred expired sessions: the lowest
	// latency ones, which are also the ones streams are placed on.
	slices.SortFunc(expired, func(a, b sessionInfo) int {
		return comparePreference(a.session.seq, a.latency, b.session.seq, b.latency)
	})
	protectedCount := min(max(options.MinIdleSession-activeCount, 0), len(expired))
	for _, s := range expired[:protectedCount] {
		s.session.idleSince = now
	}
	sessionToClose := expired[protectedCount:]
	claimed := sessionToClose[:0]
	for _, s := range sessionToClose {
		// A DNS query that took a slot without registering yet keeps it.
		if !s.session.claimIdleClose() {
			continue
		}
		c.idleSession.Remove(s.key)
		claimed = append(claimed, s)
	}
	sessionToClose = claimed
	c.idleSessionLock.Unlock()

	// Log cleanup activity if there are sessions to close or sessions were protected
	if len(sessionToClose) > 0 || protectedCount > 0 {
		if protectedCount > 0 {
			c.logger.Debug(fmt.Sprintf("[IdleCleanup] Found %d expired sessions (timeout=%v), closing %d (keeping %d lowest-latency to maintain min_idle_session=%d, current=%d)",
				len(expired), options.IdleSessionTimeout, len(sessionToClose), protectedCount, options.MinIdleSession, currentIdleCount))
		} else {
			c.logger.Debug(fmt.Sprintf("[IdleCleanup] Found %d expired sessions (timeout=%v), closing all (current=%d)",
				len(sessionToClose), options.IdleSessionTimeout, currentIdleCount))
		}
	}

	for i, s := range sessionToClose {
		c.logger.Debug(fmt.Sprintf("[IdleCleanup] Closing session #%d (seq=%d, idle=%v, idleSince=%v, latency=%v, samples=%d)",
			i+1, s.session.seq, s.idleTime, s.idleSince, s.latency.Smoothed, s.latency.Samples))

		// Report session closure metrics
		if c.metricsCallback != nil {
			age := now.Sub(s.session.createdAt).Seconds()
			c.metricsCallback.SessionClosed("idle_timeout", age)
		}

		s.session.Close()
	}

	// Update pool metrics after cleanup
	if len(sessionToClose) > 0 {
		c.updatePoolMetrics()
	}
}

// ensureIdleSessionPool ensures that at least ensure_idle_session idle
// sessions exist in the pool. When the idle sessions and those it is still
// dialing fall short of the target, it dials the difference asynchronously,
// at most ensure_idle_session_create_rate per pass.
func (c *Client) ensureIdleSessionPool(options *PoolOptions) {
	target := options.EnsureIdleSession
	// Feature disabled if ensureIdleSession is 0
	if target <= 0 {
		return
	}

	// Check if client is closing
	select {
	case <-c.die.Done():
		return
	default:
	}

	// Count the idle sessions and those still being dialed, which count too
	// or a pass soon after this one would dial them again, and reserve the
	// dials this pass starts in the same critical section.
	c.idleSessionLock.Lock()
	if c.suspended.Load() {
		// Suspended after this pass began.
		c.idleSessionLock.Unlock()
		return
	}
	currentIdleCount := c.idleSession.Len()
	pending := c.ensurePending
	deficit := target - currentIdleCount - pending
	toCreate := deficit
	if rate := options.EnsureIdleSessionCreateRate; rate > 0 && deficit > rate {
		toCreate = rate
	}
	if deficit > 0 {
		c.ensurePending += toCreate
	}
	c.idleSessionLock.Unlock()
	if deficit <= 0 {
		return
	}

	// Report deficit metrics
	if c.metricsCallback != nil {
		c.metricsCallback.EnsureIdleDeficit(deficit)
	}

	if toCreate < deficit {
		c.logger.Trace(fmt.Sprintf("[EnsureIdleSession] Current idle sessions: %d, dialing: %d, target: %d, deficit=%d, rate-limited to creating %d sessions (will create %d more in next cycle)",
			currentIdleCount, pending, target, deficit, toCreate, deficit-toCreate))
	} else {
		c.logger.Trace(fmt.Sprintf("[EnsureIdleSession] Current idle sessions: %d, dialing: %d, target: %d, creating %d new sessions",
			currentIdleCount, pending, target, toCreate))
	}

	// Report how many we're creating this cycle
	if c.metricsCallback != nil {
		c.metricsCallback.EnsureIdleCreatedCycle(toCreate)
	}

	// Create sessions asynchronously to not block the periodic check. Each
	// is counted as pending until it is in the pool, closed or failed.
	dialTimeout := ensureDialTimeout
	for i := 0; i < toCreate; i++ {
		go func(index int) {
			// The dial is not tied to any stream request, but it ends with
			// the client and after ensureDialTimeout, so that a dial that
			// never returns cannot hold its pending slot for good.
			ctx, cancel := context.WithTimeout(c.die, dialTimeout)
			defer cancel()
			var session *Session
			err := ctx.Err()
			if err == nil && c.suspended.Load() {
				// Suspended before this dial started.
				err = errIdleSuspended
			}
			if err == nil {
				session, err = c.createSession(ctx)
			}
			if err != nil {
				c.idleSessionLock.Lock()
				c.ensurePending--
				c.idleSessionLock.Unlock()
				c.logger.Trace(fmt.Sprintf("[EnsureIdleSession] Failed to create session #%d: %v", index+1, err))
				if errors.Is(err, errIdleSuspended) && !c.suspended.Load() {
					// Resumed while this reservation still counted, so
					// the resume's pass dialed nothing for it.
					go c.maintain()
				}
				return
			}

			// Report session creation for ensure_idle
			if c.metricsCallback != nil {
				c.metricsCallback.SessionCreated("ensure_idle")
			}

			// Immediately add to idle pool, unless the target was lowered
			// while it was dialed and the pool already holds what the new
			// options keep.
			c.idleSessionLock.Lock()
			c.ensurePending--
			current := c.options.Load()
			if session.IsClosed() {
				// Closed meanwhile; its dieHook already ran.
				c.idleSessionLock.Unlock()
				return
			}
			if c.suspended.Load() && session.claimIdleClose() {
				c.idleSessionLock.Unlock()
				c.logger.Debug(fmt.Sprintf("[EnsureIdleSession] Closing session #%d (seq=%d): the pool was suspended while it was dialed",
					index+1, session.seq))
				if c.metricsCallback != nil {
					c.metricsCallback.SessionClosed(suspendReason, time.Since(session.createdAt).Seconds())
				}
				session.Close()
				c.updatePoolMetrics()
				return
			}
			if current.EnsureIdleSession < target && c.idleSession.Len() >= max(current.EnsureIdleSession, current.MinIdleSession) && session.claimIdleClose() {
				c.idleSessionLock.Unlock()
				c.logger.Debug(fmt.Sprintf("[EnsureIdleSession] Closing session #%d (seq=%d): ensure_idle_session was lowered to %d while it was dialed",
					index+1, session.seq, current.EnsureIdleSession))
				if c.metricsCallback != nil {
					c.metricsCallback.SessionClosed(trimReason, time.Since(session.createdAt).Seconds())
				}
				session.Close()
				c.updatePoolMetrics()
				return
			}
			session.idleSince = time.Now()
			c.idleSession.Insert(math.MaxUint64-session.seq, session)
			c.idleSessionLock.Unlock()

			c.updatePoolMetrics()

			c.logger.Trace(fmt.Sprintf("[EnsureIdleSession] Successfully created and pooled session #%d (seq=%d)",
				index+1, session.seq))
		}(i)
	}
}

// ensureDialTimeout bounds a session dial started for ensure_idle_session. It
// is a variable so that tests can shorten it.
var ensureDialTimeout = 30 * time.Second

// ageCleanup closes idle sessions that have exceeded their maximum lifetime.
// The highest-latency ones are closed first, unmeasured ones before them and
// the oldest between equals, while respecting min_idle_session_for_age.
//
// Each session drew its lifetime from max_connection_lifetime when it opened,
// so sessions opened under an earlier, longer or non-zero setting are still
// closed at the lifetime they drew.
func (c *Client) ageCleanup(options *PoolOptions) {
	now := time.Now()
	minIdleSessionForAge := options.MinIdleSessionForAge

	type sessionToClose struct {
		session   *Session
		key       uint64
		createdAt time.Time
		age       time.Duration
		maxLife   time.Duration
		latency   Latency
	}

	var expiredSessions []sessionToClose
	var keptCount int

	// Collect all idle sessions that have exceeded their individual max lifetime
	c.idleSessionLock.Lock()
	currentIdleCount := c.idleSession.Len()
	it := c.idleSession.Iterate()
	for it.IsNotEnd() {
		session := it.Value()
		key := it.Key()
		it.MoveToNext()

		// Check if session has exceeded its individual max lifetime
		if session.maxLifetime > 0 {
			age := now.Sub(session.createdAt)
			if age >= session.maxLifetime {
				expiredSessions = append(expiredSessions, sessionToClose{
					session:   session,
					key:       key,
					createdAt: session.createdAt,
					age:       age,
					maxLife:   session.maxLifetime,
					latency:   session.Latency(),
				})
			}
		}
	}
	c.idleSessionLock.Unlock()

	// If no expired sessions, nothing to do
	if len(expiredSessions) == 0 {
		return
	}

	// Order by retirement: unmeasured first, then the highest latency, then
	// the oldest. The sessions kept are the ones streams are placed on.
	slices.SortFunc(expiredSessions, func(a, b sessionToClose) int {
		return compareRetirement(a.latency, a.createdAt, b.latency, b.createdAt)
	})

	// Calculate how many sessions we can safely close while respecting min_idle_session_for_age
	maxCanClose := currentIdleCount - minIdleSessionForAge
	if maxCanClose <= 0 {
		c.logger.Debug(fmt.Sprintf("[AgeCleanup] Found %d expired sessions, but skipping cleanup to maintain min_idle_session_for_age=%d (current=%d)",
			len(expiredSessions), minIdleSessionForAge, currentIdleCount))
		return
	}

	// Limit to closing only what we can afford
	sessionsToClose := expiredSessions
	if len(expiredSessions) > maxCanClose {
		sessionsToClose = expiredSessions[:maxCanClose]
		keptCount = len(expiredSessions) - maxCanClose
	}

	c.logger.Debug(fmt.Sprintf("[AgeCleanup] Found %d expired sessions, closing %d highest-latency (keeping %d to maintain min_idle_session_for_age=%d)",
		len(expiredSessions), len(sessionsToClose), keptCount, minIdleSessionForAge))

	// Close sessions starting from oldest
	c.idleSessionLock.Lock()
	closed := 0
	for i, s := range sessionsToClose {
		// The lock was released after collecting, so a session may have been
		// handed to a new stream since. Only close it if it is still idle.
		if !c.idleSession.Remove(s.key) {
			continue
		}
		if !s.session.claimIdleClose() {
			// A DNS query uses it; it retires once that ends.
			c.idleSession.Insert(s.key, s.session)
			continue
		}
		closed++
		c.logger.Debug(fmt.Sprintf("[AgeCleanup] Closing session #%d (seq=%d, age=%v, maxLife=%v, created=%v, latency=%v, samples=%d)",
			i+1, s.session.seq, s.age, s.maxLife, s.session.createdAt, s.latency.Smoothed, s.latency.Samples))

		// Report session closure metrics
		if c.metricsCallback != nil {
			c.metricsCallback.SessionClosed("max_age", s.age.Seconds())
		}

		// Close outside the lock to avoid blocking
		go s.session.Close()
	}
	c.idleSessionLock.Unlock()

	// Update pool metrics after cleanup
	if closed > 0 {
		c.updatePoolMetrics()
	}
}

// compareRetirement orders sessions from first to last to close: unmeasured
// before measured, then higher smoothed latency first, then older first.
func compareRetirement(a Latency, aCreated time.Time, b Latency, bCreated time.Time) int {
	aMeasured, bMeasured := a.Samples > 0, b.Samples > 0
	switch {
	case aMeasured != bMeasured:
		if !aMeasured {
			return -1
		}
		return 1
	case aMeasured && a.Smoothed != b.Smoothed:
		if a.Smoothed > b.Smoothed {
			return -1
		}
		return 1
	default:
		return aCreated.Compare(bCreated)
	}
}

// Reasons a session is retired, as reported to logs and metrics.
const (
	retireReasonIdle     = "close_after_idle"
	retireReasonLifetime = "close_after_lifetime"
	// retireReasonHandshakeFailures closes a session after
	// maxHandshakeFailures streams in a row were refused by the server.
	retireReasonHandshakeFailures = "handshake_failures"
)

// maxHandshakeFailures is how many streams in a row the server may refuse on
// a session before the client stops reusing it. One refusal is normal, an
// unreachable destination; a few in a row with no stream accepted between
// them mean the session is likely no use, and a new one costs one handshake.
const maxHandshakeFailures = 3

// retirementLifetime draws a session's lifetime under close_after_lifetime
// uniformly from [0.9, 1] of it, so that sessions created together, such as an
// ensure_idle_session batch, do not all retire at once.
func retirementLifetime(lifetime time.Duration) time.Duration {
	lifetime = min(lifetime, maxLifetime)
	jitter := lifetime / 10
	if jitter <= 0 {
		return lifetime
	}
	return lifetime - rand.N(jitter+1)
}

// retired reports whether the session has reached its close_after_lifetime
// deadline and must no longer be handed out.
func (s *Session) retired(now time.Time) bool {
	return !s.retireAt.IsZero() && !now.Before(s.retireAt)
}

// closeRetired closes a session that is not in the idle pool and logs why;
// state says whether it was idle and for how long, or that its stream ended.
func (c *Client) closeRetired(session *Session, reason string, state string) {
	age := time.Since(session.createdAt)
	latency := session.Latency()
	c.logger.Debug(fmt.Sprintf("[RetireCleanup] Closing session seq=%d (reason=%s, age=%v, %s, latency=%v, samples=%d)",
		session.seq, reason, age, state, latency.Smoothed, latency.Samples))
	if c.metricsCallback != nil {
		c.metricsCallback.SessionClosed(reason, age.Seconds())
	}
	session.Close()
	c.updatePoolMetrics()
}

// retireCleanup closes idle sessions past close_after_lifetime or idle for
// longer than close_after_idle, ignoring every pool protection. It runs before
// the other maintenance so that ensure_idle_session refills in the same pass.
//
// Each session drew its close_after_lifetime deadline when it opened, so it
// keeps it whatever the setting is now; close_after_idle is the current one.
func (c *Client) retireCleanup(options *PoolOptions) {
	closeAfterIdle := options.CloseAfterIdle
	type retiring struct {
		session *Session
		reason  string
		idleFor time.Duration
	}
	var closing []retiring
	now := time.Now()
	c.idleSessionLock.Lock()
	for it := c.idleSession.Iterate(); it.IsNotEnd(); it.MoveToNext() {
		session := it.Value()
		switch {
		case session.dnsBusy():
			// Retirement never interrupts a DNS query, as it never
			// interrupts a stream.
		case session.retired(now):
			closing = append(closing, retiring{session, retireReasonLifetime, now.Sub(session.idleSince)})
		case closeAfterIdle > 0 && now.Sub(session.idleSince) > closeAfterIdle:
			closing = append(closing, retiring{session, retireReasonIdle, now.Sub(session.idleSince)})
		}
	}
	claimed := closing[:0]
	for _, s := range closing {
		if !s.session.claimIdleClose() {
			continue
		}
		c.idleSession.Remove(math.MaxUint64 - s.session.seq)
		claimed = append(claimed, s)
	}
	closing = claimed
	c.idleSessionLock.Unlock()
	for _, s := range closing {
		c.closeRetired(s.session, s.reason, "idle "+s.idleFor.String())
	}
}

// maxLifetime caps max_connection_lifetime, its jitter and
// close_after_lifetime, about 73 years, so that lifetime+2*jitter+1 cannot
// overflow and createdAt plus the lifetime stays a valid time.
const maxLifetime = time.Duration(math.MaxInt64 / 4)

// jitteredLifetime draws a session's max_connection_lifetime uniformly from
// [lifetime-jitter, lifetime+jitter], and never below one second.
//
// It used to offset by seq*31337 nanoseconds modulo the jitter, less half of
// it. For any realistic seq that product is a few microseconds, far below a
// jitter in seconds, so every session got lifetime-jitter/2 and sessions
// created together still expired together.
//
// Both are capped at maxLifetime first, so that no setting overflows the
// arithmetic: a range wider than int64 would make rand.N panic.
func jitteredLifetime(lifetime, jitter time.Duration) time.Duration {
	lifetime = min(lifetime, maxLifetime)
	jitter = min(jitter, maxLifetime)
	if jitter > 0 {
		lifetime += rand.N(2*jitter+1) - jitter
	}
	if lifetime < time.Second {
		lifetime = time.Second
	}
	return lifetime
}
