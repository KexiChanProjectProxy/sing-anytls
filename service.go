package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"os"

	"github.com/anytls/sing-anytls/padding"
	"github.com/anytls/sing-anytls/session"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Service struct {
	users           map[[32]byte]string
	padding         atomic.TypedValue[*padding.PaddingFactory]
	handler         N.TCPConnectionHandlerEx
	fallbackHandler N.TCPConnectionHandlerEx
	logger          logger.ContextLogger
	statsProvider   session.StatsProvider
	dnsHandler      session.DNSHandler
	probeServer     *session.ProbeServer
	acceptSource    bool
	fakeTCPHandler  FakeTCPHandler
}

type ServiceConfig struct {
	PaddingScheme   []byte
	Users           []User
	Handler         N.TCPConnectionHandlerEx
	FallbackHandler N.TCPConnectionHandlerEx
	Logger          logger.ContextLogger
	// StatsProvider, when set, reports the server's view of a connection to
	// clients that ask for it.
	StatsProvider session.StatsProvider
	// DNSHandler, when set, makes the server offer DNS to clients and answer
	// their in-session queries. Its context carries the authenticated user.
	DNSHandler session.DNSHandler
	// Probe, when set, makes the server offer throughput probes to clients
	// within these limits. Its meter's context carries the authenticated
	// user.
	Probe *ProbeConfig
	// AcceptForwardedSource makes the server offer to take the address each
	// stream's connection came from on the client's side, for clients that
	// relay other people's connections. The handler finds the address a
	// client sent in its context, see ForwardedSourceFromContext. A client
	// can send any address, so whether to believe it is the handler's
	// decision; the source argument stays the connection's own peer.
	AcceptForwardedSource bool
	// FakeTCPHandler, when set, makes the server offer faketcp upgrades to
	// clients and answer them, see FakeTCPHandler and Client.UpgradeFakeTCP.
	FakeTCPHandler FakeTCPHandler
}

// FakeTCPHandler answers a faketcp upgrade; see session.FakeTCPHandler. Its
// context carries the authenticated user. When the answer is sent,
// NewConnection calls run(true) before returning and does not close the
// connection, which is the handler's from then on.
type FakeTCPHandler = session.FakeTCPHandler

// ProbeConfig is how much probing a server allows; see session.ProbeConfig.
type ProbeConfig = session.ProbeConfig

type User struct {
	Name     string
	Password string
}

func NewService(config ServiceConfig) (*Service, error) {
	service := &Service{
		handler:         config.Handler,
		fallbackHandler: config.FallbackHandler,
		logger:          config.Logger,
		statsProvider:   config.StatsProvider,
		dnsHandler:      config.DNSHandler,
		acceptSource:    config.AcceptForwardedSource,
		fakeTCPHandler:  config.FakeTCPHandler,
		users:           make(map[[32]byte]string),
	}
	if config.Probe != nil {
		service.probeServer = session.NewProbeServer(*config.Probe)
	}

	if service.handler == nil || service.logger == nil {
		return nil, os.ErrInvalid
	}

	for _, user := range config.Users {
		service.users[sha256.Sum256([]byte(user.Password))] = user.Name
	}

	if !padding.UpdatePaddingScheme(config.PaddingScheme, &service.padding) {
		return nil, errors.New("incorrect padding scheme format")
	}

	return service, nil
}

func (s *Service) UpdateUsers(users []User) {
	u := make(map[[32]byte]string)
	for _, user := range users {
		u[sha256.Sum256([]byte(user.Password))] = user.Name
	}
	s.users = u
}

// NewConnection `conn` should be plaintext
func (s *Service) NewConnection(ctx context.Context, conn net.Conn, source M.Socksaddr, onClose N.CloseHandlerFunc) error {
	b := buf.NewPacket()
	defer b.Release()

	n, err := b.ReadOnceFrom(conn)
	if err != nil {
		return err
	}
	conn = bufio.NewCachedConn(conn, b)

	by, err := b.ReadBytes(32)
	if err != nil {
		b.Resize(0, n)
		return s.fallback(ctx, conn, source, err, onClose)
	}
	var passwordSha256 [32]byte
	copy(passwordSha256[:], by)
	if user, ok := s.users[passwordSha256]; ok {
		ctx = auth.ContextWithUser(ctx, user)
	} else {
		b.Resize(0, n)
		return s.fallback(ctx, conn, source, E.New("unknown user password"), onClose)
	}
	by, err = b.ReadBytes(2)
	if err != nil {
		b.Resize(0, n)
		return s.fallback(ctx, conn, source, E.Extend(err, "read padding length"), onClose)
	}
	paddingLen := binary.BigEndian.Uint16(by)
	if paddingLen > 0 {
		_, err = b.ReadBytes(int(paddingLen))
		if err != nil {
			b.Resize(0, n)
			return s.fallback(ctx, conn, source, E.Extend(err, "read padding"), onClose)
		}
	}

	session := session.NewServerSession(conn, func(stream *session.Stream) {
		destination, err := M.SocksaddrSerializer.ReadAddrPort(stream)
		if err != nil {
			s.logger.ErrorContext(ctx, "ReadAddrPort:", err)
			return
		}

		streamCtx := ctx
		if forwarded := stream.ForwardedSource(); forwarded.IsValid() {
			streamCtx = ContextWithForwardedSource(ctx, forwarded)
		}
		s.handler.NewConnectionEx(streamCtx, wrapUoTStream(stream, destination), source, destination, onClose)
	}, &s.padding, s.logger)
	session.SetAcceptForwardedSource(s.acceptSource)
	session.SetStatsProvider(s.statsProvider)
	session.SetProbeServer(ctx, s.probeServer)
	if s.dnsHandler != nil {
		dnsCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		session.SetDNSHandler(dnsCtx, s.dnsHandler)
	}
	session.SetFakeTCPHandler(ctx, passwordSha256, s.fakeTCPHandler)
	session.Run()
	if session.Detached() {
		// The session handed conn to the faketcp handler, which owns it now.
		if run := session.FakeTCPRun(); run != nil {
			run(true)
		}
		return nil
	}
	session.Close()
	return nil
}

func (s *Service) fallback(ctx context.Context, conn net.Conn, source M.Socksaddr, err error, onClose N.CloseHandlerFunc) error {
	if s.fallbackHandler == nil {
		return E.Extend(err, "fallback disabled")
	}
	s.fallbackHandler.NewConnectionEx(ctx, conn, source, M.Socksaddr{}, onClose)
	return nil
}
