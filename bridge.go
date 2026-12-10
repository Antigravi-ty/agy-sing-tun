package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

type upstreamTarget struct {
	addr   string
	client *socks.Client
}

// BridgeHandler implements tun.Handler and forwards TUN flows to an atomically
// hot-swappable SOCKS5 upstream.
type BridgeHandler struct {
	current       atomic.Pointer[upstreamTarget]
	dnsAddr       string
	logger        logger.ContextLogger
	activeConns   atomic.Int64
	totalSwitches atomic.Int64
	dialTimeout   time.Duration
}

func NewBridgeHandler(initialUpstream string, dnsAddr string, log logger.ContextLogger) (*BridgeHandler, error) {
	if log == nil {
		log = logger.NOP()
	}
	h := &BridgeHandler{
		dnsAddr:     dnsAddr,
		logger:      log,
		dialTimeout: 10 * time.Second,
	}
	if err := h.SetUpstream(initialUpstream); err != nil {
		return nil, err
	}
	h.totalSwitches.Store(0)
	return h, nil
}

func (h *BridgeHandler) SetUpstream(addr string) error {
	parsed := M.ParseSocksaddr(addr)
	if !parsed.IsValid() || parsed.Port == 0 {
		return fmt.Errorf("invalid upstream socks5 address: %q", addr)
	}
	client := socks.NewClient(N.SystemDialer, parsed, socks.Version5, "", "")
	h.current.Store(&upstreamTarget{
		addr:   addr,
		client: client,
	})
	h.totalSwitches.Add(1)
	return nil
}

func (h *BridgeHandler) Upstream() string {
	if target := h.current.Load(); target != nil {
		return target.addr
	}
	return ""
}

func (h *BridgeHandler) ActiveConns() int64 {
	return h.activeConns.Load()
}

func (h *BridgeHandler) TotalSwitches() int64 {
	return h.totalSwitches.Load()
}

func (h *BridgeHandler) JudgeFlow(_ uint8, _ netip.AddrPort, _ netip.AddrPort, _ []byte) tun.FlowVerdict {
	return tun.FlowVerdict{Action: tun.ActionAccept}
}

func (h *BridgeHandler) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	dnsTarget := h.dnsAddr
	if dnsTarget == "" {
		dnsTarget = destination.String()
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), h.dialTimeout)
		defer cancel()

		var d net.Dialer
		conn, err := d.DialContext(ctx, "udp", dnsTarget)
		if err != nil {
			h.logger.Error("dns dial failed: ", err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			h.logger.Error("dns write failed: ", err)
			return
		}
		respBuf := buf.NewSize(4096)
		n, err := conn.Read(respBuf.FreeBytes())
		if err != nil {
			respBuf.Release()
			h.logger.Error("dns read failed: ", err)
			return
		}
		respBuf.Truncate(n)
		if err := writer.WritePacket(respBuf, source); err != nil {
			respBuf.Release()
			h.logger.Error("dns writeback failed: ", err)
		}
	}()
}

func (h *BridgeHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.activeConns.Add(1)
	defer func() {
		h.activeConns.Add(-1)
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()

	target := h.current.Load()
	if target == nil {
		h.logger.Error("no upstream configured")
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, h.dialTimeout)
	remoteConn, err := target.client.DialContext(dialCtx, N.NetworkTCP, destination)
	cancel()
	if err != nil {
		h.logger.Error("tcp dial via ", target.addr, " to ", destination, " failed: ", err)
		return
	}
	defer remoteConn.Close()

	_ = bufio.CopyConn(ctx, conn, remoteConn)
}

func (h *BridgeHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.activeConns.Add(1)
	defer func() {
		h.activeConns.Add(-1)
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()

	target := h.current.Load()
	if target == nil {
		h.logger.Error("no upstream configured")
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, h.dialTimeout)
	remoteNetPacketConn, err := target.client.ListenPacket(dialCtx, destination)
	cancel()
	if err != nil {
		h.logger.Error("udp dial via ", target.addr, " to ", destination, " failed: ", err)
		return
	}
	defer remoteNetPacketConn.Close()

	remotePacketConn := bufio.NewPacketConn(remoteNetPacketConn)
	_ = bufio.CopyPacketConn(ctx, conn, remotePacketConn)
}
