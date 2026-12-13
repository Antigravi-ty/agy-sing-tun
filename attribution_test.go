package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestAttributionStoreLifecycle(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	store := NewAttributionStore()
	store.nowFn = func() time.Time { return now }

	store.RecordOpen(AttributionEntry{
		EphemeralPort: 50001,
		Proto:         "tcp",
		SourceIP:      "172.19.0.1",
		SourcePort:    12345,
		DstIP:         "1.1.1.1",
		DstPort:       443,
		PID:           4242,
		ProcessPath:   "/Applications/Safari.app/Contents/MacOS/Safari",
	})

	entries := store.Query(nil, 0)
	if len(entries) != 1 || entries[0].ClosedAtMs != nil {
		t.Fatalf("expected 1 open entry, got %+v", entries)
	}

	now = now.Add(10 * time.Second)
	store.MarkClosed(50001)

	p := uint16(50001)
	entries = store.Query(&p, 0)
	if len(entries) != 1 || entries[0].ClosedAtMs == nil {
		t.Fatalf("expected 1 closed entry within TTL, got %+v", entries)
	}

	// Still kept before 5m TTL expires.
	now = now.Add(4*time.Minute + 59*time.Second)
	if got := store.Query(&p, 0); len(got) != 1 {
		t.Fatalf("expected closed entry kept before 5m TTL, got %d", len(got))
	}

	// Evicted once 5m TTL elapses.
	now = now.Add(2 * time.Second)
	if got := store.Query(&p, 0); len(got) != 0 {
		t.Fatalf("expected closed entry pruned after 5m TTL, got %d", len(got))
	}

	// Bounded at 4096 entries.
	for i := 0; i < attributionMaxEntries+20; i++ {
		store.RecordOpen(AttributionEntry{
			EphemeralPort: uint16(10000 + i),
			Proto:         "tcp",
			SourceIP:      "172.19.0.1",
			SourcePort:    uint16(2000 + (i % 1000)),
			DstIP:         "8.8.8.8",
			DstPort:       443,
			StartedAtMs:   now.UnixMilli() + int64(i),
		})
	}
	all := store.Query(nil, 0)
	if len(all) != attributionMaxEntries {
		t.Fatalf("expected store capped at %d entries, got %d", attributionMaxEntries, len(all))
	}
}

func TestControlAttributionEndpoint(t *testing.T) {
	addr, stop := startMockSocks5Echo(t, "ATTR")
	defer stop()

	h, err := NewBridgeHandler(addr, "", nil)
	if err != nil {
		t.Fatalf("NewBridgeHandler failed: %v", err)
	}
	mux := NewControlMux(h)

	// Empty initially.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/attribution", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var emptyResp attributionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &emptyResp); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !emptyResp.OK || emptyResp.Count != 0 || emptyResp.Entries == nil {
		t.Fatalf("unexpected empty response: %+v", emptyResp)
	}

	h.attribution.RecordOpen(AttributionEntry{
		EphemeralPort: 41001,
		Proto:         "tcp",
		SourceIP:      "172.19.0.1",
		SourcePort:    5555,
		DstIP:         "1.1.1.1",
		DstPort:       80,
		PID:           100,
		ProcessPath:   "/usr/bin/curl",
		StartedAtMs:   1000,
	})
	h.attribution.RecordOpen(AttributionEntry{
		EphemeralPort: 41002,
		Proto:         "udp",
		SourceIP:      "172.19.0.1",
		SourcePort:    5556,
		DstIP:         "8.8.4.4",
		DstPort:       443,
		PID:           101,
		ProcessPath:   "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		StartedAtMs:   2000,
	})

	// Query by ?port=41001
	recPort := httptest.NewRecorder()
	mux.ServeHTTP(recPort, httptest.NewRequest(http.MethodGet, "/attribution?port=41001", nil))
	if recPort.Code != http.StatusOK {
		t.Fatalf("expected 200 for ?port=41001, got %d", recPort.Code)
	}
	var portResp attributionResponse
	if err := json.Unmarshal(recPort.Body.Bytes(), &portResp); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if portResp.Count != 1 || portResp.Entries[0].ProcessPath != "/usr/bin/curl" {
		t.Fatalf("unexpected port filter response: %+v", portResp)
	}

	// Query with ?limit=1 returns newest entry.
	recLimit := httptest.NewRecorder()
	mux.ServeHTTP(recLimit, httptest.NewRequest(http.MethodGet, "/attribution?limit=1", nil))
	if recLimit.Code != http.StatusOK {
		t.Fatalf("expected 200 for ?limit=1, got %d", recLimit.Code)
	}
	var limitResp attributionResponse
	if err := json.Unmarshal(recLimit.Body.Bytes(), &limitResp); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if limitResp.Count != 1 || limitResp.Entries[0].EphemeralPort != 41002 {
		t.Fatalf("expected newest entry 41002, got %+v", limitResp)
	}

	// Reject invalid query parameters.
	badPort := httptest.NewRecorder()
	mux.ServeHTTP(badPort, httptest.NewRequest(http.MethodGet, "/attribution?port=invalid", nil))
	if badPort.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid port, got %d", badPort.Code)
	}
	badLimit := httptest.NewRecorder()
	mux.ServeHTTP(badLimit, httptest.NewRequest(http.MethodGet, "/attribution?limit=-5", nil))
	if badLimit.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid limit, got %d", badLimit.Code)
	}
}

func TestDialerEphemeralPortCaptureTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	peerPortCh := make(chan uint16, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if tcpAddr, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			peerPortCh <- uint16(tcpAddr.Port)
		}
		handleMockSocks5Conn(c, "CAP")
	}()

	h, err := NewBridgeHandler(ln.Addr().String(), "", nil)
	if err != nil {
		t.Fatalf("NewBridgeHandler failed: %v", err)
	}
	mux := NewControlMux(h)

	c1, s1 := net.Pipe()
	done := make(chan struct{})
	go h.NewConnectionEx(
		context.Background(),
		s1,
		M.ParseSocksaddr("172.19.0.1:33445"),
		M.ParseSocksaddr("93.184.216.34:443"),
		func(_ error) { close(done) },
	)

	_, _ = c1.Write([]byte("ping"))
	buf := make([]byte, 32)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c1.Read(buf)
	if err != nil || string(buf[:n]) != "CAP:ping" {
		t.Fatalf("unexpected echo: %q, err=%v", string(buf[:n]), err)
	}

	var acceptedPort uint16
	select {
	case acceptedPort = <-peerPortCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peer port")
	}

	// Active entry must match acceptedPort and flow tuple.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/attribution?port=%d", acceptedPort), nil))
	var resp attributionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if resp.Count != 1 {
		t.Fatalf("expected 1 attribution entry for port %d, got %d", acceptedPort, resp.Count)
	}
	got := resp.Entries[0]
	if got.Proto != "tcp" || got.SourceIP != "172.19.0.1" || got.SourcePort != 33445 || got.DstIP != "93.184.216.34" || got.DstPort != 443 || got.ClosedAtMs != nil {
		t.Fatalf("unexpected attribution entry: %+v", got)
	}

	_ = c1.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for NewConnectionEx close")
	}

	// Closed entry should now carry closedAtMs.
	recAfter := httptest.NewRecorder()
	mux.ServeHTTP(recAfter, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/attribution?port=%d", acceptedPort), nil))
	var respAfter attributionResponse
	if err := json.Unmarshal(recAfter.Body.Bytes(), &respAfter); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if respAfter.Count != 1 || respAfter.Entries[0].ClosedAtMs == nil {
		t.Fatalf("expected closedAtMs populated after close, got %+v", respAfter)
	}
}

func TestDialerEphemeralPortCaptureUDP(t *testing.T) {
	udpRelay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp failed: %v", err)
	}
	defer udpRelay.Close()
	relayPort := uint16(udpRelay.LocalAddr().(*net.UDPAddr).Port)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp failed: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 256)
		if _, err := io.ReadFull(c, b[:2]); err != nil {
			return
		}
		_, _ = io.ReadFull(c, b[:int(b[1])])
		_, _ = c.Write([]byte{0x05, 0x00})
		// Request header VER CMD RSV ATYP
		if _, err := io.ReadFull(c, b[:4]); err != nil {
			return
		}
		_, _ = io.ReadFull(c, b[:4+2])
		// Reply with UDP relay bind address.
		reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(reply[8:10], relayPort)
		_, _ = c.Write(reply)
		_, _ = io.Copy(io.Discard, c)
	}()

	h, err := NewBridgeHandler(ln.Addr().String(), "", nil)
	if err != nil {
		t.Fatalf("NewBridgeHandler failed: %v", err)
	}
	pc := newMockPacketConn()
	done := make(chan struct{})
	go h.NewPacketConnectionEx(
		context.Background(),
		pc,
		M.ParseSocksaddr("172.19.0.1:44556"),
		M.ParseSocksaddr("8.8.4.4:8443"),
		func(_ error) { close(done) },
	)

	deadline := time.Now().Add(2 * time.Second)
	var entries []AttributionEntry
	for time.Now().Before(deadline) {
		entries = h.Attribution(nil, 0)
		if len(entries) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 UDP attribution entry, got %d", len(entries))
	}
	if entries[0].Proto != "udp" || entries[0].EphemeralPort == 0 || entries[0].SourcePort != 44556 || entries[0].DstPort != 8443 {
		t.Fatalf("unexpected UDP attribution entry: %+v", entries[0])
	}

	_ = pc.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for NewPacketConnectionEx close")
	}
}
