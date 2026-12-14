package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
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

const (
	FrontendTUN        = "tun"
	FrontendRuleSOCKS  = "rule_socks"
	FrontendProxySOCKS = "proxy_socks"
)

type frontendTracker struct {
	mu          sync.RWMutex
	listenAddr  string
	enabled     bool
	activeConns atomic.Int64
	totalConns  atomic.Int64
}

type upstreamTarget struct {
	addr   string
	client *socks.Client
}

// BridgeHandler implements tun.Handler and forwards TUN and SOCKS5 frontend
// flows to an atomically hot-swappable SOCKS5 upstream.
type BridgeHandler struct {
	current       atomic.Pointer[upstreamTarget]
	dnsAddr       string
	logger        logger.ContextLogger
	activeConns   atomic.Int64
	totalSwitches atomic.Int64
	dialTimeout   time.Duration
	attribution   *AttributionStore
	baseDialer    N.Dialer
	frontends     map[string]*frontendTracker
	tunAddrs      atomic.Pointer[[]netip.Addr]
}

// ValidateDNSLoopGuard prevents TUN routing loops when -auto-route is enabled
// by requiring -dns to point to a loopback address unless explicitly allowed.
func ValidateDNSLoopGuard(dnsAddr string, autoRoute bool, allowExternalDNS bool) error {
	if !autoRoute || allowExternalDNS {
		return nil
	}
	trimmed := strings.TrimSpace(dnsAddr)
	if trimmed == "" {
		return fmt.Errorf("-dns cannot be empty when -auto-route is enabled (fallback to destination IP causes a TUN routing loop); set a loopback target like 127.0.0.1:1053 or pass -allow-external-dns")
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil || port == "" {
		return fmt.Errorf("invalid -dns address %q: %w", dnsAddr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("external -dns target %q is not loopback and would cause a TUN routing loop when -auto-route is enabled; use 127.0.0.1/::1 or pass -allow-external-dns", dnsAddr)
	}
	return nil
}

func NewBridgeHandler(initialUpstream string, dnsAddr string, log logger.ContextLogger) (*BridgeHandler, error) {
	if log == nil {
		log = logger.NOP()
	}
	h := &BridgeHandler{
		dnsAddr:     dnsAddr,
		logger:      log,
		dialTimeout: 10 * time.Second,
		attribution: NewAttributionStore(),
		baseDialer:  N.SystemDialer,
		frontends: map[string]*frontendTracker{
			FrontendTUN:        {},
			FrontendRuleSOCKS:  {},
			FrontendProxySOCKS: {},
		},
	}
	if err := h.SetUpstream(initialUpstream); err != nil {
		return nil, err
	}
	h.totalSwitches.Store(0)
	return h, nil
}

var ErrUpstreamUnreachable = errors.New("upstream unreachable")

// CheckUpstreamReachable verifies TCP reachability to an upstream SOCKS5 address.
func CheckUpstreamReachable(addr string, timeout time.Duration) error {
	parsed := M.ParseSocksaddr(addr)
	if !parsed.IsValid() || parsed.Port == 0 {
		return fmt.Errorf("invalid upstream socks5 address: %q", addr)
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return fmt.Errorf("%w: reason: initial upstream %q unreachable: %v", ErrUpstreamUnreachable, addr, err)
	}
	_ = conn.Close()
	return nil
}

// RunPostStartCanary runs a post-TUN connectivity probe within timeout and invokes onFail on error.
func RunPostStartCanary(ctx context.Context, probeFn func(context.Context) error, timeout time.Duration, onFail func(reason string)) error {
	if probeFn == nil {
		return nil
	}
	cCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := probeFn(cCtx); err != nil {
		reason := fmt.Sprintf("post-TUN canary failed: %v", err)
		if onFail != nil {
			onFail(reason)
		}
		return fmt.Errorf("reason: %s", reason)
	}
	return nil
}

// SetUpstreamChecked verifies TCP reachability before atomically swapping the upstream target.
func (h *BridgeHandler) SetUpstreamChecked(addr string, timeout time.Duration) error {
	if err := CheckUpstreamReachable(addr, timeout); err != nil {
		return err
	}
	return h.SetUpstream(addr)
}

func (h *BridgeHandler) SetUpstream(addr string) error {
	parsed := M.ParseSocksaddr(addr)
	if !parsed.IsValid() || parsed.Port == 0 {
		return fmt.Errorf("invalid upstream socks5 address: %q", addr)
	}
	base := h.baseDialer
	if base == nil {
		base = N.SystemDialer
	}
	client := socks.NewClient(&trackingDialer{base: base}, parsed, socks.Version5, "", "")
	h.current.Store(&upstreamTarget{
		addr:   addr,
		client: client,
	})
	h.totalSwitches.Add(1)
	return nil
}

func (h *BridgeHandler) ConfigureFrontend(name string, listenAddr string, enabled bool) {
	fe, ok := h.frontends[name]
	if !ok {
		return
	}
	fe.mu.Lock()
	fe.listenAddr = listenAddr
	fe.enabled = enabled
	fe.mu.Unlock()
}

func (h *BridgeHandler) trackFrontendStart(name string) {
	if fe, ok := h.frontends[name]; ok {
		fe.activeConns.Add(1)
		fe.totalConns.Add(1)
	}
}

func (h *BridgeHandler) trackFrontendEnd(name string) {
	if fe, ok := h.frontends[name]; ok {
		fe.activeConns.Add(-1)
	}
}

func (h *BridgeHandler) FrontendStats() map[string]FrontendStats {
	out := make(map[string]FrontendStats, len(h.frontends))
	for name, fe := range h.frontends {
		fe.mu.RLock()
		listenAddr := fe.listenAddr
		enabled := fe.enabled
		fe.mu.RUnlock()
		out[name] = FrontendStats{
			Name:        name,
			ListenAddr:  listenAddr,
			Enabled:     enabled,
			ActiveConns: fe.activeConns.Load(),
			TotalConns:  fe.totalConns.Load(),
		}
	}
	return out
}

func (h *BridgeHandler) Attribution(port *uint16, limit int) []AttributionEntry {
	return h.AttributionFiltered(port, "", limit)
}

func (h *BridgeHandler) AttributionFiltered(port *uint16, frontend string, limit int) []AttributionEntry {
	if h.attribution == nil {
		return []AttributionEntry{}
	}
	return h.attribution.QueryFiltered(port, frontend, limit)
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

var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func (h *BridgeHandler) SetTUNAddrs(addrs []netip.Addr) {
	clean := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if !addr.IsValid() {
			continue
		}
		clean = append(clean, addr.Unmap())
	}
	h.tunAddrs.Store(&clean)
}

func (h *BridgeHandler) JudgeFlow(_ uint8, _ netip.AddrPort, destination netip.AddrPort, _ []byte) tun.FlowVerdict {
	dst := destination.Addr()
	if !dst.IsValid() {
		return tun.FlowVerdict{Action: tun.ActionDrop}
	}
	dst = dst.Unmap()
	if dst.IsLoopback() || dst.IsMulticast() || dst.IsLinkLocalMulticast() || dst == ipv4Broadcast {
		return tun.FlowVerdict{Action: tun.ActionDrop}
	}
	if ptr := h.tunAddrs.Load(); ptr != nil {
		for _, tunAddr := range *ptr {
			if dst == tunAddr {
				return tun.FlowVerdict{Action: tun.ActionDrop}
			}
		}
	}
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

func (h *BridgeHandler) recordFlowAttribution(frontend string, proto string, ephemeralPort uint16, source M.Socksaddr, destination M.Socksaddr) {
	if h.attribution == nil || ephemeralPort == 0 {
		return
	}
	pid, procPath := resolveFlowProcess(proto, source, destination)
	h.attribution.RecordOpen(AttributionEntry{
		EphemeralPort: ephemeralPort,
		Frontend:      frontend,
		Proto:         proto,
		SourceIP:      source.AddrString(),
		SourcePort:    source.Port,
		DstIP:         destination.AddrString(),
		DstPort:       destination.Port,
		PID:           pid,
		ProcessPath:   procPath,
		StartedAtMs:   time.Now().UnixMilli(),
	})
}

func (h *BridgeHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.handleTCPConn(ctx, FrontendTUN, conn, source, destination, onClose)
}

func (h *BridgeHandler) handleTCPConn(ctx context.Context, frontend string, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.activeConns.Add(1)
	h.trackFrontendStart(frontend)
	var ephemeralPort uint16
	defer func() {
		if ephemeralPort > 0 && h.attribution != nil {
			h.attribution.MarkClosed(ephemeralPort)
		}
		h.trackFrontendEnd(frontend)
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
	dialCtx = withPortRecorder(dialCtx, func(_ string, port uint16) {
		ephemeralPort = port
	})
	remoteConn, err := target.client.DialContext(dialCtx, N.NetworkTCP, destination)
	cancel()
	if err != nil {
		h.logger.Error("tcp dial via ", target.addr, " to ", destination, " failed: ", err)
		if lc, ok := conn.(interface{ HandshakeFailure(error) error }); ok {
			_ = lc.HandshakeFailure(err)
		}
		return
	}
	defer remoteConn.Close()

	if lc, ok := conn.(interface{ ConnHandshakeSuccess(net.Conn) error }); ok {
		if err := lc.ConnHandshakeSuccess(conn); err != nil {
			h.logger.Error("socks handshake reply failed: ", err)
			return
		}
	}

	h.recordFlowAttribution(frontend, "tcp", ephemeralPort, source, destination)
	_ = bufio.CopyConn(ctx, conn, remoteConn)
}

func (h *BridgeHandler) forwardDNSPacketConn(ctx context.Context, conn N.PacketConn, destination M.Socksaddr) {
	var d net.Dialer
	dialCtx, cancel := context.WithTimeout(ctx, h.dialTimeout)
	dnsConn, err := d.DialContext(dialCtx, "udp", h.dnsAddr)
	cancel()
	if err != nil {
		h.logger.Error("dns dial to ", h.dnsAddr, " failed: ", err)
		return
	}
	defer dnsConn.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			b := buf.NewPacket()
			n, err := dnsConn.Read(b.FreeBytes())
			if err != nil {
				b.Release()
				_ = conn.Close()
				return
			}
			b.Truncate(n)
			if err := conn.WritePacket(b, destination); err != nil {
				b.Release()
				_ = conn.Close()
				return
			}
		}
	}()

	for {
		b := buf.NewPacket()
		_, err := conn.ReadPacket(b)
		if err != nil {
			b.Release()
			break
		}
		_, err = dnsConn.Write(b.Bytes())
		b.Release()
		if err != nil {
			break
		}
	}
	_ = dnsConn.Close()
	<-done
}

func (h *BridgeHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.handlePacketConn(ctx, FrontendTUN, conn, source, destination, onClose)
}

func (h *BridgeHandler) handlePacketConn(ctx context.Context, frontend string, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.activeConns.Add(1)
	h.trackFrontendStart(frontend)
	var ephemeralPort uint16
	defer func() {
		if ephemeralPort > 0 && h.attribution != nil {
			h.attribution.MarkClosed(ephemeralPort)
		}
		h.trackFrontendEnd(frontend)
		h.activeConns.Add(-1)
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()

	if destination.Port == 53 && h.dnsAddr != "" {
		h.forwardDNSPacketConn(ctx, conn, destination)
		return
	}

	target := h.current.Load()
	if target == nil {
		h.logger.Error("no upstream configured")
		return
	}

	var tcpPort uint16
	dialCtx, cancel := context.WithTimeout(ctx, h.dialTimeout)
	dialCtx = withPortRecorder(dialCtx, func(network string, port uint16) {
		if network == N.NetworkUDP {
			ephemeralPort = port
		} else if tcpPort == 0 {
			tcpPort = port
		}
	})
	remoteNetPacketConn, err := target.client.ListenPacket(dialCtx, destination)
	cancel()
	if err != nil {
		h.logger.Error("udp dial via ", target.addr, " to ", destination, " failed: ", err)
		return
	}
	defer remoteNetPacketConn.Close()

	if ephemeralPort == 0 {
		ephemeralPort = tcpPort
	}
	h.recordFlowAttribution(frontend, "udp", ephemeralPort, source, destination)

	remotePacketConn := bufio.NewPacketConn(remoteNetPacketConn)
	_ = bufio.CopyPacketConn(ctx, conn, remotePacketConn)
}
