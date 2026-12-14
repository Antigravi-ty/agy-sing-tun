package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func startMockSocks5Echo(t *testing.T, tag string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSocks5Conn(c, tag)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func handleMockSocks5Conn(c net.Conn, tag string) {
	defer c.Close()
	buf := make([]byte, 256)
	// Method negotiation
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(c, buf[:nMethods]); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	// Request: VER CMD RSV ATYP
	if _, err := io.ReadFull(c, buf[:4]); err != nil {
		return
	}
	switch buf[3] {
	case 0x01:
		_, _ = io.ReadFull(c, buf[:4+2])
	case 0x03:
		_, _ = io.ReadFull(c, buf[:1])
		_, _ = io.ReadFull(c, buf[:int(buf[0])+2])
	case 0x04:
		_, _ = io.ReadFull(c, buf[:16+2])
	}
	// Reply success
	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(reply[8:10], 1080)
	if _, err := c.Write(reply); err != nil {
		return
	}
	// Echo tag + payload
	payload := make([]byte, 64)
	n, err := c.Read(payload)
	if err != nil && n == 0 {
		return
	}
	_, _ = c.Write(append([]byte(tag+":"), payload[:n]...))
}

func TestControlSwitchAndHotSwap(t *testing.T) {
	addrA, stopA := startMockSocks5Echo(t, "A")
	defer stopA()
	addrB, stopB := startMockSocks5Echo(t, "B")
	defer stopB()

	h, err := NewBridgeHandler(addrA, "", nil)
	if err != nil {
		t.Fatalf("NewBridgeHandler failed: %v", err)
	}
	mux := NewControlMux(h)

	// 1. Health & initial status
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rec.Code)
	}

	// 2. Traffic goes to A initially
	c1, s1 := net.Pipe()
	go h.NewConnectionEx(context.Background(), s1, M.ParseSocksaddr("172.19.0.1:12345"), M.ParseSocksaddr("1.1.1.1:80"), nil)
	_, _ = c1.Write([]byte("hello"))
	resp1 := make([]byte, 64)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n1, err := c1.Read(resp1)
	_ = c1.Close()
	if err != nil {
		t.Fatalf("read from A failed: %v", err)
	}
	if string(resp1[:n1]) != "A:hello" {
		t.Fatalf("expected A:hello, got %q", string(resp1[:n1]))
	}

	// 3. Reject invalid switch
	badReq := httptest.NewRequest(http.MethodPost, "/switch", bytes.NewBufferString(`{"upstream":"not-a-port"}`))
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid upstream, got %d", badRec.Code)
	}

	// 4. Switch to B
	swBody, _ := json.Marshal(switchRequest{Upstream: addrB})
	swReq := httptest.NewRequest(http.MethodPost, "/switch", bytes.NewBuffer(swBody))
	swRec := httptest.NewRecorder()
	mux.ServeHTTP(swRec, swReq)
	if swRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /switch, got %d (%s)", swRec.Code, swRec.Body.String())
	}

	// 5. New traffic goes to B
	c2, s2 := net.Pipe()
	go h.NewConnectionEx(context.Background(), s2, M.ParseSocksaddr("172.19.0.1:12346"), M.ParseSocksaddr("1.1.1.1:80"), nil)
	_, _ = c2.Write([]byte("world"))
	resp2 := make([]byte, 64)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n2, err := c2.Read(resp2)
	_ = c2.Close()
	if err != nil {
		t.Fatalf("read from B failed: %v", err)
	}
	if string(resp2[:n2]) != "B:world" {
		t.Fatalf("expected B:world, got %q", string(resp2[:n2]))
	}
	if h.TotalSwitches() != 1 {
		t.Fatalf("expected TotalSwitches=1, got %d", h.TotalSwitches())
	}
}

func TestParseTUNPrefixes(t *testing.T) {
	v4, v6, err := parseTUNPrefixes("172.19.0.1/30", "fdfe:dcba:9876::1/126")
	if err != nil {
		t.Fatalf("expected valid v4+v6 prefixes, got err: %v", err)
	}
	if len(v4) != 1 || len(v6) != 1 {
		t.Fatalf("expected 1 v4 and 1 v6 prefix, got %d/%d", len(v4), len(v6))
	}

	v4Only, v6Disabled, err := parseTUNPrefixes("172.19.0.1/30", "")
	if err != nil {
		t.Fatalf("expected valid v4-only when inet6 is empty, got err: %v", err)
	}
	if len(v4Only) != 1 || len(v6Disabled) != 0 {
		t.Fatalf("expected 1 v4 and 0 v6 prefixes, got %d/%d", len(v4Only), len(v6Disabled))
	}

	if _, _, err := parseTUNPrefixes("fdfe:dcba:9876::1/126", ""); err == nil {
		t.Fatal("expected error when -inet4 is an IPv6 prefix")
	}
	if _, _, err := parseTUNPrefixes("172.19.0.1/30", "172.19.0.1/30"); err == nil {
		t.Fatal("expected error when -inet6 is an IPv4 prefix")
	}
}

func TestValidateDNSLoopGuard(t *testing.T) {
	if err := ValidateDNSLoopGuard("127.0.0.1:1053", true, false); err != nil {
		t.Fatalf("expected loopback IPv4 DNS to pass, got %v", err)
	}
	if err := ValidateDNSLoopGuard("[::1]:1053", true, false); err != nil {
		t.Fatalf("expected loopback IPv6 DNS to pass, got %v", err)
	}
	if err := ValidateDNSLoopGuard("", true, false); err == nil {
		t.Fatal("expected empty -dns with auto-route to fail loop guard")
	}
	if err := ValidateDNSLoopGuard("8.8.8.8:53", true, false); err == nil {
		t.Fatal("expected external -dns 8.8.8.8:53 with auto-route to fail loop guard")
	}
	if err := ValidateDNSLoopGuard("8.8.8.8:53", false, false); err != nil {
		t.Fatalf("expected external -dns to pass when auto-route=false, got %v", err)
	}
	if err := ValidateDNSLoopGuard("8.8.8.8:53", true, true); err != nil {
		t.Fatalf("expected external -dns to pass when allowExternalDNS=true, got %v", err)
	}
}

func getClosedLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestPreflightUnreachable(t *testing.T) {
	closed := getClosedLocalAddr(t)
	err := CheckUpstreamReachable(closed, 300*time.Millisecond)
	if err == nil {
		t.Fatal("expected preflight error for unreachable upstream")
	}
	if !errors.Is(err, ErrUpstreamUnreachable) {
		t.Fatalf("expected ErrUpstreamUnreachable, got %v", err)
	}
}

func TestSwitchPreDialGuardPreservesExistingUpstream(t *testing.T) {
	addrA, stopA := startMockSocks5Echo(t, "A")
	defer stopA()

	h, err := NewBridgeHandler(addrA, "127.0.0.1:1053", nil)
	if err != nil {
		t.Fatalf("NewBridgeHandler failed: %v", err)
	}
	mux := NewControlMux(h)

	closed := getClosedLocalAddr(t)
	body, _ := json.Marshal(switchRequest{Upstream: closed})
	req := httptest.NewRequest(http.MethodPost, "/switch", bytes.NewBuffer(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway for unreachable switch target, got %d (%s)", rec.Code, rec.Body.String())
	}
	if h.Upstream() != addrA {
		t.Fatalf("expected existing upstream %q preserved, got %q", addrA, h.Upstream())
	}
	if h.TotalSwitches() != 0 {
		t.Fatalf("expected TotalSwitches=0 after rejected switch, got %d", h.TotalSwitches())
	}
}

func TestPostStartCanaryAutoTeardown(t *testing.T) {
	teardownReason := ""
	err := RunPostStartCanary(context.Background(), func(_ context.Context) error {
		return errors.New("dial tcp timeout")
	}, 500*time.Millisecond, func(reason string) {
		teardownReason = reason
	})
	if err == nil {
		t.Fatal("expected canary error on failing probe")
	}
	if teardownReason == "" {
		t.Fatal("expected teardown callback to receive non-empty reason")
	}

	teardownCalled := false
	if err := RunPostStartCanary(context.Background(), func(_ context.Context) error {
		return nil
	}, 500*time.Millisecond, func(_ string) {
		teardownCalled = true
	}); err != nil {
		t.Fatalf("expected passing canary to return nil, got %v", err)
	}
	if teardownCalled {
		t.Fatal("did not expect teardown callback on passing canary")
	}
}

type mockPacketConn struct {
	inCh     chan []byte
	outCh    chan []byte
	closedCh chan struct{}
}

func newMockPacketConn() *mockPacketConn {
	return &mockPacketConn{
		inCh:     make(chan []byte, 4),
		outCh:    make(chan []byte, 4),
		closedCh: make(chan struct{}),
	}
}

func (m *mockPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	select {
	case <-m.closedCh:
		return M.Socksaddr{}, io.EOF
	case pkt := <-m.inCh:
		_, _ = b.Write(pkt)
		return M.ParseSocksaddr("172.19.0.1:54321"), nil
	}
}

func (m *mockPacketConn) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	defer b.Release()
	cp := append([]byte(nil), b.Bytes()...)
	select {
	case <-m.closedCh:
		return io.ErrClosedPipe
	case m.outCh <- cp:
		return nil
	}
}

func (m *mockPacketConn) Close() error {
	select {
	case <-m.closedCh:
	default:
		close(m.closedCh)
	}
	return nil
}

func (m *mockPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(172, 19, 0, 1)} }
func (m *mockPacketConn) SetDeadline(_ time.Time) error      { return nil }
func (m *mockPacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (m *mockPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

func TestDNSUDP53DirectForwarding(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp failed: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 2048)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		resp := append([]byte("DNS-OK:"), buf[:n]...)
		_, _ = pc.WriteTo(resp, addr)
	}()

	unreachableSocks := getClosedLocalAddr(t)
	h, err := NewBridgeHandler(unreachableSocks, pc.LocalAddr().String(), nil)
	if err != nil {
		t.Fatalf("NewBridgeHandler failed: %v", err)
	}

	conn := newMockPacketConn()
	done := make(chan struct{})
	go h.NewPacketConnectionEx(
		context.Background(),
		conn,
		M.ParseSocksaddr("172.19.0.1:54321"),
		M.ParseSocksaddr("8.8.8.8:53"),
		func(_ error) { close(done) },
	)

	query := []byte("example.com-A")
	conn.inCh <- query

	select {
	case got := <-conn.outCh:
		want := "DNS-OK:example.com-A"
		if string(got) != want {
			t.Fatalf("expected %q, got %q", want, string(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for direct UDP port 53 DNS response")
	}

	_ = conn.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for NewPacketConnectionEx onClose")
	}
}

func TestJudgeFlowLoopAndSelfIPGuard(t *testing.T) {
	addrA, stopA := startMockSocks5Echo(t, "A")
	defer stopA()

	h, err := NewBridgeHandler(addrA, "127.0.0.1:1053", nil)
	if err != nil {
		t.Fatalf("NewBridgeHandler failed: %v", err)
	}
	h.SetTUNAddrs([]netip.Addr{
		netip.MustParseAddr("172.19.0.1"),
		netip.MustParseAddr("fdfe:dcba:9876::1"),
	})

	tunSrc4 := netip.MustParseAddrPort("172.19.0.1:54321")
	tunSrc6 := netip.MustParseAddrPort("[fdfe:dcba:9876::1]:54321")

	dropCases := []struct {
		name string
		src  netip.AddrPort
		dst  netip.AddrPort
	}{
		{"invalid dst", tunSrc4, netip.AddrPort{}},
		{"tun self v4", tunSrc4, netip.MustParseAddrPort("172.19.0.1:443")},
		{"tun self v6", tunSrc6, netip.MustParseAddrPort("[fdfe:dcba:9876::1]:443")},
		{"loopback v4", tunSrc4, netip.MustParseAddrPort("127.0.0.1:8080")},
		{"loopback v6", tunSrc6, netip.MustParseAddrPort("[::1]:8080")},
		{"multicast v4", tunSrc4, netip.MustParseAddrPort("224.0.0.251:5353")},
		{"link-local multicast v6", tunSrc6, netip.MustParseAddrPort("[ff02::fb]:5353")},
		{"global multicast v6", tunSrc6, netip.MustParseAddrPort("[ff0e::1]:9000")},
		{"broadcast v4", tunSrc4, netip.MustParseAddrPort("255.255.255.255:67")},
	}
	for _, tc := range dropCases {
		verdict := h.JudgeFlow(4, tc.src, tc.dst, nil)
		if verdict.Action != tun.ActionDrop {
			t.Fatalf("%s: expected ActionDrop, got %v", tc.name, verdict.Action)
		}
	}

	acceptCases := []struct {
		name string
		src  netip.AddrPort
		dst  netip.AddrPort
	}{
		{"public v4 from tun self src", tunSrc4, netip.MustParseAddrPort("1.1.1.1:443")},
		{"fakeip v4 from tun self src", tunSrc4, netip.MustParseAddrPort("198.18.0.5:80")},
		{"public v6 from tun self src", tunSrc6, netip.MustParseAddrPort("[2606:4700:4700::1111]:443")},
	}
	for _, tc := range acceptCases {
		verdict := h.JudgeFlow(4, tc.src, tc.dst, nil)
		if verdict.Action != tun.ActionAccept {
			t.Fatalf("%s: expected ActionAccept, got %v", tc.name, verdict.Action)
		}
	}
}

