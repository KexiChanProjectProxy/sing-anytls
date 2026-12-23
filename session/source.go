package session

import (
	"bytes"
	"context"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// forwardedSourceWait bounds how long SendForwardedSource waits for the
// server's settings on a session that has not received them yet. Past it the
// stream goes on without its source.
var forwardedSourceWait = 3 * time.Second

// SetAcceptForwardedSource makes a server session offer to take the source
// addresses of its streams, and keep the ones clients send, see
// Stream.ForwardedSource. Whether to believe them is the caller's decision.
// It must be called before Run.
func (s *Session) SetAcceptForwardedSource(accept bool) {
	s.acceptSource = accept
}

// setStreamSource records the source a client sent for stream sid. Only an IP
// address is kept, and only the first one a stream gets. It is called from
// recvLoop.
func (s *Session) setStreamSource(sid uint32, data []byte) {
	source, err := M.SocksaddrSerializer.ReadAddrPort(bytes.NewReader(data))
	if err != nil || !source.IsIP() {
		return
	}
	source = source.Unwrap()
	s.streamLock.RLock()
	stream, ok := s.streams[sid]
	s.streamLock.RUnlock()
	if ok {
		stream.forwardedSource.CompareAndSwap(nil, &source)
	}
}

// ForwardedSource is the source address the client sent for the stream, or
// an invalid address when it sent none. The client claims it: nothing checks
// it against the connection the stream came on.
//
// The client sends it before the stream's first data, so it is final once
// the destination has been read from the stream.
func (s *Stream) ForwardedSource() M.Socksaddr {
	if source := s.forwardedSource.Load(); source != nil {
		return *source
	}
	return M.Socksaddr{}
}

// SendForwardedSource tells the server which address the stream's connection
// came from. It must be called before anything is written to the stream. It
// only sends to a server that offered to take it, and reports whether it
// did. When the session has not received the server's settings yet, it waits
// for them for a while; a server that does not answer in time gets a stream
// without its source.
func (s *Stream) SendForwardedSource(ctx context.Context, source M.Socksaddr) (bool, error) {
	sess := s.sess
	if !sess.isClient || sess.dnsClient == nil || !source.IsIP() {
		return false, nil
	}
	select {
	case <-sess.dnsClient.ready:
	default:
		timer := time.NewTimer(forwardedSourceWait)
		select {
		case <-sess.dnsClient.ready:
			timer.Stop()
		case <-timer.C:
			return false, nil
		case <-ctx.Done():
			timer.Stop()
			return false, ctx.Err()
		}
	}
	// A closed session marks its settings as received without an offer.
	if !sess.sourceOffered.Load() {
		return false, nil
	}
	source = source.Unwrap()
	buffer := buf.NewSize(M.SocksaddrSerializer.AddrPortLen(source))
	defer buffer.Release()
	if err := M.SocksaddrSerializer.WriteAddrPort(buffer, source); err != nil {
		return false, err
	}
	f := newFrame(cmdStreamSource, s.id)
	f.data = buffer.Bytes()
	if _, err := sess.writeControlFrame(f); err != nil {
		return false, err
	}
	return true, nil
}
