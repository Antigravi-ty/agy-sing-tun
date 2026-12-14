package main

import (
	std_bufio "bufio"
	"context"
	"errors"
	"net"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

type socksFrontendHandler struct {
	handler  *BridgeHandler
	frontend string
}

func (s *socksFrontendHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	s.handler.handleTCPConn(ctx, s.frontend, conn, source, destination, onClose)
}

func (s *socksFrontendHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	s.handler.handlePacketConn(ctx, s.frontend, conn, source, destination, onClose)
}

// SocksFrontend exposes a local SOCKS5 listener forwarding flows through BridgeHandler.
type SocksFrontend struct {
	name     string
	listener net.Listener
}

func StartSocksFrontend(ctx context.Context, name string, listenAddr string, handler *BridgeHandler, udpTimeout time.Duration) (*SocksFrontend, error) {
	if udpTimeout <= 0 {
		udpTimeout = 5 * time.Minute
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	actualAddr := ln.Addr().String()
	handler.ConfigureFrontend(name, actualAddr, true)

	fe := &SocksFrontend{
		name:     name,
		listener: ln,
	}
	socksHandler := &socksFrontendHandler{
		handler:  handler,
		frontend: name,
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
					handler.logger.Error("socks frontend ", name, " accept failed: ", err)
				}
				return
			}
			go func(c net.Conn) {
				source := M.SocksaddrFromNet(c.RemoteAddr())
				if err := socks.HandleConnectionEx(
					ctx,
					c,
					std_bufio.NewReader(c),
					nil,
					socksHandler,
					nil,
					udpTimeout,
					source,
					nil,
				); err != nil {
					_ = c.Close()
				}
			}(conn)
		}
	}()

	return fe, nil
}

func (f *SocksFrontend) Addr() string {
	if f == nil || f.listener == nil {
		return ""
	}
	return f.listener.Addr().String()
}

func (f *SocksFrontend) Close() error {
	if f == nil || f.listener == nil {
		return nil
	}
	return f.listener.Close()
}
