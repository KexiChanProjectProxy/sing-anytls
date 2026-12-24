package session

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/util"
	"github.com/sagernet/sing/common/logger"

	"go.uber.org/goleak"
)

// A server refuses an upgrade it cannot honour, and the session carries on.
func TestFakeTCPUpgradeRefusedBySession(t *testing.T) {
	for _, test := range []struct {
		name       string
		faketcp    bool
		openStream bool
		reason     string
	}{
		{name: "not asked in settings", reason: "client did not ask for faketcp in its settings"},
		{name: "open stream", faketcp: true, openStream: true, reason: "session has open streams"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ignore := goleak.IgnoreCurrent()
			defer goleak.VerifyNone(t, ignore)

			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			pad := testPadding()
			server := NewServerSession(serverConn, func(stream *Stream) {}, pad, logger.NOP())
			called := make(chan struct{}, 1)
			server.SetFakeTCPHandler(context.Background(), [32]byte{}, func(context.Context, net.Conn, [32]byte, []byte) ([]byte, func(bool), error) {
				called <- struct{}{}
				return nil, func(bool) {}, nil
			})
			done := make(chan struct{})
			go func() {
				server.Run()
				close(done)
			}()

			// net.Pipe does not buffer, so the server's frames are read while
			// the client's are written.
			type rawFrame struct {
				cmd  byte
				data []byte
			}
			frames := make(chan rawFrame, 16)
			go func() {
				defer close(frames)
				var hdr rawHeader
				for {
					if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
						return
					}
					data := make([]byte, hdr.Length())
					if _, err := io.ReadFull(clientConn, data); err != nil {
						return
					}
					frames <- rawFrame{cmd: hdr.Cmd(), data: data}
				}
			}()
			write := func(cmd byte, sid uint32, data []byte) {
				b := make([]byte, headerOverHeadSize+len(data))
				b[0] = cmd
				binary.BigEndian.PutUint32(b[1:], sid)
				binary.BigEndian.PutUint16(b[5:], uint16(len(data)))
				copy(b[headerOverHeadSize:], data)
				if _, err := clientConn.Write(b); err != nil {
					t.Fatalf("write: %v", err)
				}
			}

			settings := util.StringMap{"v": "2", "padding-md5": pad.Load().Md5}
			if test.faketcp {
				settings["faketcp"] = "1"
			}
			write(cmdSettings, 0, settings.ToBytes())
			if test.openStream {
				write(cmdSYN, 1, nil)
			}
			write(cmdFakeTCPUpgrade, 0, []byte("offer"))

			timeout := time.After(3 * time.Second)
			for {
				var f rawFrame
				select {
				case f = <-frames:
				case <-timeout:
					t.Fatal("no answer to the upgrade")
				}
				if f.cmd == cmdServerSettings && util.StringMapFromBytes(f.data)["faketcp"] != "1" {
					t.Fatal("server with a handler did not offer faketcp")
				}
				if f.cmd != cmdFakeTCPUpgradeAck {
					continue
				}
				if len(f.data) == 0 || f.data[0] != fakeTCPRefused || string(f.data[1:]) != test.reason {
					t.Fatalf("ack = %q; want a refusal saying %q", f.data, test.reason)
				}
				break
			}
			select {
			case <-called:
				t.Fatal("handler called for an upgrade the session refused")
			default:
			}

			// The session still frames: a heartbeat is answered.
			write(cmdHeartRequest, 0, nil)
			if f := <-frames; f.cmd != cmdHeartResponse {
				t.Fatalf("after the refusal the server sent command %d", f.cmd)
			}
			if server.Detached() {
				t.Fatal("refused session reports detached")
			}
			clientConn.Close()
			<-done
			for range frames {
			}
		})
	}
}

// A handler whose answer cannot be sent is told so, to release what it set
// up for the upgrade.
func TestFakeTCPAnswerNotSent(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	clientConn, serverConn := net.Pipe()
	pad := testPadding()
	server := NewServerSession(serverConn, func(stream *Stream) {}, pad, logger.NOP())
	ran := make(chan bool, 1)
	server.SetFakeTCPHandler(context.Background(), [32]byte{}, func(context.Context, net.Conn, [32]byte, []byte) ([]byte, func(bool), error) {
		return []byte("answer"), func(accepted bool) { ran <- accepted }, nil
	})
	done := make(chan struct{})
	go func() {
		server.Run()
		close(done)
	}()
	write := func(cmd byte, data []byte) {
		b := make([]byte, headerOverHeadSize+len(data))
		b[0] = cmd
		binary.BigEndian.PutUint16(b[5:], uint16(len(data)))
		copy(b[headerOverHeadSize:], data)
		if _, err := clientConn.Write(b); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	// Read until the server's settings, then stop reading: the answer
	// blocks on the pipe until the client goes away.
	settingsRead := make(chan struct{})
	go func() {
		var hdr rawHeader
		for {
			if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
				return
			}
			data := make([]byte, hdr.Length())
			if _, err := io.ReadFull(clientConn, data); err != nil {
				return
			}
			if hdr.Cmd() == cmdServerSettings {
				close(settingsRead)
				return
			}
		}
	}()
	write(cmdSettings, util.StringMap{"v": "2", "padding-md5": pad.Load().Md5, "faketcp": "1"}.ToBytes())
	<-settingsRead
	write(cmdFakeTCPUpgrade, []byte("offer"))
	clientConn.Close()

	select {
	case accepted := <-ran:
		if accepted {
			t.Fatal("run(true) for an answer that was not sent")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run not called for an answer that was not sent")
	}
	<-done
	if server.Detached() {
		t.Fatal("session reports detached")
	}
}

// A client that keeps asking for refused upgrades loses its session.
func TestFakeTCPRefusalsClose(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	pad := testPadding()
	server := NewServerSession(serverConn, func(stream *Stream) {}, pad, logger.NOP())
	server.SetFakeTCPHandler(context.Background(), [32]byte{}, func(context.Context, net.Conn, [32]byte, []byte) ([]byte, func(bool), error) {
		return nil, nil, io.ErrUnexpectedEOF
	})
	done := make(chan struct{})
	go func() {
		server.Run()
		close(done)
	}()
	go io.Copy(io.Discard, clientConn)
	write := func(cmd byte, data []byte) error {
		b := make([]byte, headerOverHeadSize+len(data))
		b[0] = cmd
		binary.BigEndian.PutUint16(b[5:], uint16(len(data)))
		copy(b[headerOverHeadSize:], data)
		_, err := clientConn.Write(b)
		return err
	}
	write(cmdSettings, util.StringMap{"v": "2", "padding-md5": pad.Load().Md5, "faketcp": "1"}.ToBytes())
	for i := 0; i < maxFakeTCPRefusals+1; i++ {
		if write(cmdFakeTCPUpgrade, []byte("offer")) != nil {
			break
		}
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("session survived repeated refused upgrades")
	}
}
