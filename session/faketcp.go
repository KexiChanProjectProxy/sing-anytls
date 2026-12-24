package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/anytls/sing-anytls/padding"
	"github.com/anytls/sing-anytls/util"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/logger"
)

// A faketcp upgrade turns a fresh, authenticated session into a plain
// connection: the client sends an offer, the server's handler answers it, and
// from the frame carrying the answer on neither side writes or reads another
// frame. Each side hands the connection, positioned right after that frame,
// to its caller.

const (
	fakeTCPAccepted byte = 0
	fakeTCPRefused  byte = 1
)

// maxFakeTCPPayload is the most an upgrade or acceptance frame can carry: the
// offer, or the status byte and the answer.
const maxFakeTCPPayload = 0xFFFF

// FakeTCPHandler answers a client's faketcp upgrade on conn, the connection
// the session ran on, authenticated with passwordSha256. ctx carries the
// authenticated user as a stream's does. An error refuses the upgrade with
// its text and leaves the session as it was. Otherwise the server tries to
// send the answer and then calls run, if not nil, exactly once: with true
// once the answer is sent and the session has stopped using conn, which is
// now the handler's to use and close; with false when the answer could not
// be sent, and conn is then closed with the session. run(false) is where the
// handler releases what it set up for the upgrade.
type FakeTCPHandler func(ctx context.Context, conn net.Conn, passwordSha256 [32]byte, offer []byte) (answer []byte, run func(accepted bool), err error)

var (
	// ErrFakeTCPUnsupported is returned when the server does not offer
	// faketcp upgrades.
	ErrFakeTCPUnsupported = errors.New("anytls: server does not offer faketcp upgrades")
	// ErrFakeTCPPayloadTooLarge is returned when an offer does not fit in a
	// frame.
	ErrFakeTCPPayloadTooLarge = errors.New("anytls: faketcp offer too large")
)

// FakeTCPRefusedError is returned when the server refuses an upgrade.
type FakeTCPRefusedError struct {
	Reason string
}

func (e *FakeTCPRefusedError) Error() string {
	return "anytls: faketcp upgrade refused: " + e.Reason
}

type fakeTCPServerState struct {
	ctx            context.Context
	passwordSha256 [32]byte
	handler        FakeTCPHandler
	// run is the accepted handler's run, read after Run returns.
	run func(accepted bool)
	// refusals counts refused upgrades, from recvLoop.
	refusals int
}

// maxFakeTCPRefusals is how many upgrades a server refuses on one session
// before closing it: a client asks once per session, and each answer costs
// the handler work.
const maxFakeTCPRefusals = 4

// SetFakeTCPHandler makes a server session offer faketcp upgrades and answer
// them with handler. It must be called before Run.
func (s *Session) SetFakeTCPHandler(ctx context.Context, passwordSha256 [32]byte, handler FakeTCPHandler) {
	if handler == nil {
		s.fakeTCPServer = nil
		return
	}
	s.fakeTCPServer = &fakeTCPServerState{ctx: ctx, passwordSha256: passwordSha256, handler: handler}
}

// FakeTCPRun returns the run of the upgrade the session accepted, or nil. It
// is only meaningful once Run has returned and Detached reports true.
func (s *Session) FakeTCPRun() func(accepted bool) {
	if s.fakeTCPServer == nil || !s.Detached() {
		return nil
	}
	return s.fakeTCPServer.run
}

// handleFakeTCPUpgrade answers a client's upgrade from recvLoop, and reports
// whether the session handed its connection over, when recvLoop must stop.
// A refusal keeps the session as it was; the client closes it.
func (s *Session) handleFakeTCPUpgrade(offer []byte, clientOffered bool) bool {
	if s.isClient {
		return false
	}
	refuse := func(reason string) bool {
		if state := s.fakeTCPServer; state != nil {
			state.refusals++
			if state.refusals > maxFakeTCPRefusals {
				s.Close()
				return false
			}
		}
		f := newFrame(cmdFakeTCPUpgradeAck, 0)
		f.data = append([]byte{fakeTCPRefused}, reason...)
		if len(f.data) > maxFakeTCPPayload {
			f.data = f.data[:maxFakeTCPPayload]
		}
		s.writeControlFrame(f)
		return false
	}
	state := s.fakeTCPServer
	switch {
	case state == nil:
		return refuse("faketcp not offered")
	case !clientOffered:
		return refuse("client did not ask for faketcp in its settings")
	}
	// The connection can only change hands while nothing else is framed on it.
	s.streamLock.RLock()
	open := len(s.streams)
	s.streamLock.RUnlock()
	if open > 0 {
		return refuse("session has open streams")
	}
	if s.probeServer != nil && s.probeServer.started.Load() {
		// A probe writes frames and closes the session on its own.
		return refuse("session has run a probe")
	}

	answer, run, err := state.handler(state.ctx, s.conn, state.passwordSha256, offer)
	if err != nil {
		return refuse(err.Error())
	}
	if run == nil {
		run = func(bool) {}
	}
	if 1+len(answer) > maxFakeTCPPayload {
		run(false)
		return refuse("faketcp answer too large")
	}
	f := newFrame(cmdFakeTCPUpgradeAck, 0)
	f.data = append([]byte{fakeTCPAccepted}, answer...)
	if err := s.writeFinalFrame(f); err != nil {
		run(false)
		return false
	}
	if !s.detach() {
		// Closed while the answer was written, conn with it.
		run(false)
		return false
	}
	state.run = run
	return true
}

type fakeTCPResult struct {
	answer []byte
	err    error
}

type fakeTCPClientState struct {
	once   sync.Once
	result chan fakeTCPResult
}

// finish records the upgrade's outcome; the first one wins.
func (c *fakeTCPClientState) finish(answer []byte, err error) {
	c.once.Do(func() {
		c.result <- fakeTCPResult{answer: answer, err: err}
	})
}

// handleFakeTCPUpgradeAck takes the server's answer from recvLoop, and
// reports whether recvLoop must stop: always on a session dialed for an
// upgrade, which either hands its connection over or is done.
func (s *Session) handleFakeTCPUpgradeAck(payload []byte) bool {
	state := s.fakeTCPClient
	if !s.isClient || state == nil {
		return false
	}
	switch {
	case len(payload) > 0 && payload[0] == fakeTCPAccepted:
		if s.detach() {
			state.finish(payload[1:], nil)
		} else {
			state.finish(nil, io.ErrClosedPipe)
		}
	case len(payload) > 0 && payload[0] == fakeTCPRefused:
		state.finish(nil, &FakeTCPRefusedError{Reason: string(payload[1:])})
	default:
		state.finish(nil, errors.New("anytls: malformed faketcp answer"))
	}
	return true
}

// UpgradeFakeTCP runs a faketcp upgrade on conn, a freshly authenticated
// connection, and returns the server's answer. On success the session is gone
// and conn, positioned right after the answer and with no deadline set, is
// the caller's; on failure conn is closed. ctx bounds the whole exchange.
func UpgradeFakeTCP(ctx context.Context, conn net.Conn, _padding *atomic.TypedValue[*padding.PaddingFactory], logger logger.Logger, clientMetadata string, offer []byte) ([]byte, error) {
	if len(offer) > maxFakeTCPPayload {
		conn.Close()
		return nil, ErrFakeTCPPayloadTooLarge
	}
	// No heartbeats, statistics or DNS: the session writes only its settings
	// and the upgrade, so that nothing can follow the upgrade on the wire.
	s := NewClientSession(conn, _padding, logger, 0, clientMetadata)
	state := &fakeTCPClientState{result: make(chan fakeTCPResult, 1)}
	s.fakeTCPClient = state

	// Closing the session unblocks any read or write it is in, so that ctx
	// bounds the exchange; a session already detached is not touched.
	stop := context.AfterFunc(ctx, func() { s.Close() })
	go func() {
		err := s.recvLoop()
		if err == nil {
			err = io.ErrClosedPipe
		}
		state.finish(nil, err)
	}()

	settings := util.StringMap{
		"v":           "2",
		"client":      clientMetadata,
		"padding-md5": _padding.Load().Md5,
		"faketcp":     "1",
	}
	f := newFrame(cmdSettings, 0)
	f.data = settings.ToBytes()
	s.settingsSentAt.Store(monoNow())
	// The upgrade follows the settings without waiting for the server's, as
	// a stream's SYN would. A failed write closes the session, which ends the
	// receive loop with the outcome.
	if _, err := s.writeControlFrame(f); err == nil {
		upgrade := newFrame(cmdFakeTCPUpgrade, 0)
		upgrade.data = offer
		s.writeFinalFrame(upgrade)
	}

	result := <-state.result
	if !stop() {
		if result.err == nil {
			// The answer won the race with ctx, but the caller has gone.
			conn.Close()
		}
		return nil, ctx.Err()
	}
	if result.err != nil {
		s.Close()
		return nil, result.err
	}
	return result.answer, nil
}

// errWritesClosed is returned by writes after the session's last frame, the
// faketcp upgrade or its acceptance, when the connection is changing hands.
var errWritesClosed error = writesClosedError{}

type writesClosedError struct{}

func (writesClosedError) Error() string { return "anytls: session handed over" }
func (writesClosedError) Unwrap() error { return io.ErrClosedPipe }

// closeAfterWriteError closes the session after a failed write, unless the
// write failed because the session is handing its connection over: closing it
// then would take the connection from the upgrade that was just answered.
func (s *Session) closeAfterWriteError(err error) {
	if errors.Is(err, errWritesClosed) {
		return
	}
	s.Close()
}
