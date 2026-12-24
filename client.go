package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/anytls/sing-anytls/session"
	"github.com/anytls/sing-anytls/util"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// MetricsCallback provides hooks for reporting metrics
type MetricsCallback interface {
	// Session pool metrics
	SessionPoolUpdate(idle, active, total int)
	SessionCreated(reason string)
	SessionClosed(reason string, ageSeconds float64)
	SessionOldest(ageSeconds float64)

	// Ensure idle session metrics
	EnsureIdleDeficit(deficit int)
	EnsureIdleCreatedCycle(count int)

	// Stream metrics
	StreamOpened()
	StreamClosed()
	StreamError()
}

type ClientConfig struct {
	Password                    string
	IdleSessionCheckInterval    time.Duration
	IdleSessionTimeout          time.Duration
	MaxConnectionLifetime       time.Duration
	ConnectionLifetimeJitter    time.Duration
	MinIdleSession              int
	MinIdleSessionForAge        int
	EnsureIdleSession           int
	EnsureIdleSessionCreateRate int
	Heartbeat                   time.Duration
	DisableReuse                bool
	// ClientMetadata is sent to the server as the "client" setting verbatim.
	// It is empty unless set.
	ClientMetadata string
	// CloseAfterIdle closes a session idle for longer than this, and
	// CloseAfterLifetime stops reusing a session older than this (less up to a
	// tenth at random) and closes it once idle. Both ignore the pool's
	// protections and never interrupt a stream. Zero disables each.
	CloseAfterIdle     time.Duration
	CloseAfterLifetime time.Duration
	DialOut            util.DialOutFunc
	Logger             logger.ContextLogger
	MetricsCallback    MetricsCallback
}

type Client struct {
	passwordSha256 []byte
	dialOut        util.DialOutFunc
	sessionClient  *session.Client
	padding        atomic.TypedValue[*padding.PaddingFactory]
	logger         logger.ContextLogger
}

func NewClient(ctx context.Context, config ClientConfig) (*Client, error) {
	pw := sha256.Sum256([]byte(config.Password))
	c := &Client{
		passwordSha256: pw[:],
		dialOut:        config.DialOut,
		logger:         config.Logger,
	}
	// Initialize the padding state of this client
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &c.padding)
	c.sessionClient = session.NewClient(ctx, config.Logger, c.createOutboundConnection, &c.padding, config.IdleSessionCheckInterval, config.IdleSessionTimeout, config.MaxConnectionLifetime, config.ConnectionLifetimeJitter, config.MinIdleSession, config.MinIdleSessionForAge, config.EnsureIdleSession, config.EnsureIdleSessionCreateRate, config.Heartbeat, config.DisableReuse, config.MetricsCallback, config.ClientMetadata)
	c.sessionClient.SetSessionRetirement(config.CloseAfterIdle, config.CloseAfterLifetime)
	return c, nil
}

// PoolOptions are the session options a running client can change. They are
// the ClientConfig fields of the same names; see session.PoolOptions for when
// a change to each takes effect.
type PoolOptions = session.PoolOptions

// PoolOptions returns the options in effect, after the defaults NewClient
// applies: an IdleSessionCheckInterval or IdleSessionTimeout of 5s or less
// reads as 30s.
func (c *Client) PoolOptions() PoolOptions {
	return c.sessionClient.PoolOptions()
}

// SetPoolOptions changes the pool options of the running client. It returns
// an error, changing nothing, when a value is negative or the client is
// closed. Otherwise it applies the options and runs one maintenance pass
// before returning:
//
//   - IdleSessionCheckInterval resets the maintenance ticker at once, with the
//     same 5s-or-less-means-30s default as NewClient.
//   - IdleSessionTimeout, MinIdleSession, MinIdleSessionForAge,
//     EnsureIdleSession, EnsureIdleSessionCreateRate and CloseAfterIdle are
//     read by every maintenance pass, the one run here included: sessions a
//     lowered timeout has expired close now, and a raised EnsureIdleSession
//     starts dialing now (the dials finish in the background).
//   - Heartbeat applies at once to every open session, and to sessions opened
//     later; zero stops heartbeats.
//   - MaxConnectionLifetime, ConnectionLifetimeJitter, CloseAfterLifetime and
//     ClientMetadata apply to sessions opened from now on; open sessions keep
//     the deadlines they drew and the metadata they sent.
//
// Lowering MinIdleSession or EnsureIdleSession does not close idle sessions by
// itself; call TrimIdleSessions for that. With DisableReuse there is no pool:
// the options are stored, the heartbeat applied, and no pass runs.
func (c *Client) SetPoolOptions(options PoolOptions) error {
	return c.sessionClient.SetPoolOptions(options)
}

// TrimIdleSessions closes the idle sessions beyond the keep most preferred
// ones (measured, lowest latency, newest) at once and returns how many it
// closed. It never touches a session carrying a stream, and never closes an
// idle session with DNS queries in flight, which counts toward keep. It does
// not change any option, and returns 0 with DisableReuse.
func (c *Client) TrimIdleSessions(keep int) int {
	return c.sessionClient.TrimIdleSessions(keep)
}

// SetIdleSuspended suspends or resumes the idle pool and returns how many idle
// sessions it closed. While suspended no session is kept idle: idle sessions
// close at once, a session closes when its last stream ends, and
// ensure_idle_session dials nothing. Streams still open, on new sessions, and
// are never interrupted. Resuming refills the pool as the options say. See
// session.Client.SetIdleSuspended.
func (c *Client) SetIdleSuspended(suspended bool) int {
	return c.sessionClient.SetIdleSuspended(suspended)
}

// IdleSuspended reports whether the idle pool is suspended.
func (c *Client) IdleSuspended() bool {
	return c.sessionClient.IdleSuspended()
}

// SetStatsHandler makes sessions opened from now on ask the server for its view
// of the connection, and delivers each report to handler with the number of
// the session it describes. It is harmless against a server that does not
// report: the request is ignored and handler is never called.
func (c *Client) SetStatsHandler(handler session.StatsHandler) {
	c.sessionClient.SetStatsHandler(handler)
}

// IdleLatency returns the latency of the session a new connection would use,
// the lowest among measured idle sessions, or false when there is none.
func (c *Client) IdleLatency() (time.Duration, bool) {
	return c.sessionClient.IdleLatency()
}

// HasIdleDNSSession reports whether a DNS query can go on an established idle
// session right away, without dialing a new one.
func (c *Client) HasIdleDNSSession() bool {
	return c.sessionClient.HasIdleDNSSession()
}

// SetSelectHandler reports the session each new stream is placed on.
func (c *Client) SetSelectHandler(handler session.SelectHandler) {
	c.sessionClient.SetSelectHandler(handler)
}

// ExchangeDNS sends a DNS message to the server and returns its answer. It
// returns ErrDNSUnsupported when the server does not offer DNS.
func (c *Client) ExchangeDNS(ctx context.Context, request []byte) ([]byte, error) {
	return c.sessionClient.ExchangeDNS(ctx, request)
}

// Errors returned by ExchangeDNS.
var (
	ErrDNSUnsupported     = session.ErrDNSUnsupported
	ErrDNSServerFailed    = session.ErrDNSServerFailed
	ErrDNSMessageTooLarge = session.ErrDNSMessageTooLarge
)

// Probe fills one session with filler to measure the path's capacity in one
// direction. It returns ErrProbeUnsupported when the server does not offer
// probes, and a *ProbeRefusedError when it refuses this one.
func (c *Client) Probe(ctx context.Context, request ProbeRequest) (ProbeResult, error) {
	return c.sessionClient.Probe(ctx, request)
}

// IdleSessions describes the idle sessions, which a probe can name by Seq.
func (c *Client) IdleSessions() []session.SessionInfo {
	return c.sessionClient.IdleSessions()
}

// ContextWithKeepSession marks a CreateProxy context whose session is kept for
// the next stream while the pool is suspended, as a latency test that warms a
// session and then times a stream on it needs. See session.ContextWithKeepSession.
func ContextWithKeepSession(ctx context.Context) context.Context {
	return session.ContextWithKeepSession(ctx)
}

// Probe types and errors.
type (
	ProbeRequest      = session.ProbeRequest
	ProbeResult       = session.ProbeResult
	ProbeDirection    = session.ProbeDirection
	ProbeMeter        = session.ProbeMeter
	ProbeRun          = session.ProbeRun
	ProbeRefusedError = session.ProbeRefusedError
)

const (
	ProbeDownload = session.ProbeDownload
	ProbeUpload   = session.ProbeUpload
)

var (
	ErrProbeUnsupported        = session.ErrProbeUnsupported
	ErrProbeSessionUnavailable = session.ErrProbeSessionUnavailable
	ErrProbeTimeout            = session.ErrProbeTimeout
)

// UpgradeFakeTCP dials a new connection, authenticated like any session but
// kept out of the pool, sends the server offer, and once the server's handler
// accepts it returns the connection and the handler's answer. Neither side
// frames anything on the connection after that, and it is the caller's to use
// and close. It returns ErrFakeTCPUnsupported when the server does not offer
// upgrades and a *FakeTCPRefusedError when it refuses this one. ctx bounds the
// whole exchange.
func (c *Client) UpgradeFakeTCP(ctx context.Context, offer []byte) (net.Conn, []byte, error) {
	conn, err := c.createOutboundConnection(ctx)
	if err != nil {
		return nil, nil, err
	}
	answer, err := session.UpgradeFakeTCP(ctx, conn, &c.padding, c.logger, c.sessionClient.PoolOptions().ClientMetadata, offer)
	if err != nil {
		return nil, nil, err
	}
	return conn, answer, nil
}

// FakeTCP errors.
type FakeTCPRefusedError = session.FakeTCPRefusedError

var (
	ErrFakeTCPUnsupported     = session.ErrFakeTCPUnsupported
	ErrFakeTCPPayloadTooLarge = session.ErrFakeTCPPayloadTooLarge
)

func (c *Client) CreateProxy(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	return c.CreateProxyFrom(ctx, M.Socksaddr{}, destination)
}

// CreateProxyFrom is CreateProxy for a connection that came from source, for
// a client that relays other people's connections. A server that offered to
// take it gets source along with the stream, see ServiceConfig. Without an
// IP source, or with a server that did not offer, it is CreateProxy.
func (c *Client) CreateProxyFrom(ctx context.Context, source M.Socksaddr, destination M.Socksaddr) (net.Conn, error) {
	conn, err := c.sessionClient.CreateStream(ctx)
	if err != nil {
		return nil, err
	}
	if source.IsIP() {
		if stream, ok := conn.(*session.Stream); ok {
			if _, err = stream.SendForwardedSource(ctx, source); err != nil {
				conn.Close()
				return nil, err
			}
		}
	}
	err = M.SocksaddrSerializer.WriteAddrPort(conn, destination)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return wrapUoTStream(conn, destination), nil
}

func (c *Client) createOutboundConnection(ctx context.Context) (net.Conn, error) {
	conn, err := c.dialOut(ctx)
	if err != nil {
		return nil, err
	}

	// The authentication write follows ctx, so that a server that stops
	// reading cannot hold the dial, and the queries waiting for it, forever.
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetWriteDeadline(time.Now())
	})

	b := buf.NewPacket()
	defer b.Release()

	b.Write(c.passwordSha256)
	var paddingLen int
	if pad := c.padding.Load().GenerateRecordPayloadSizes(0); len(pad) > 0 {
		paddingLen = pad[0]
	}
	binary.BigEndian.PutUint16(b.Extend(2), uint16(paddingLen))
	if paddingLen > 0 {
		b.WriteZeroN(paddingLen)
	}

	_, err = b.WriteTo(conn)
	if !stop() {
		// ctx ended, so the write deadline was or is about to be set.
		conn.Close()
		return nil, context.Cause(ctx)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}

	return conn, nil
}

func (h *Client) Close() error {
	return h.sessionClient.Close()
}
