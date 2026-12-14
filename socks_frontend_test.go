package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func startMockSocks5Upstream(t *testing.T, replyTag string) (string, *atomic.Int64, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	var hits atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 260)
				if _, err := io.ReadFull(conn, buf[:2]); err != nil {
					return
				}
				nMethods := int(buf[1])
				if _, err := io.ReadFull(conn, buf[:nMethods]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})

				if _, err := io.ReadFull(conn, buf[:4]); err != nil {
					return
				}
				switch buf[3] {
				case 0x01:
					if _, err := io.ReadFull(conn, buf[:6]); err != nil {
						return
					}
				case 0x03:
					if _, err := io.ReadFull(conn, buf[:1]); err != nil {
						return
					}
					dlen := int(buf[0])
					if _, err := io.ReadFull(conn, buf[:dlen+2]); err != nil {
						return
					}
				case 0x04:
					if _, err := io.ReadFull(conn, buf[:18]); err != nil {
						return
					}
				default:
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				hits.Add(1)
				_, _ = conn.Write([]byte(replyTag))
			}(c)
		}
	}()
	return ln.Addr().String(), &hits, func() { _ = ln.Close() }
}

func dialViaSocks5Frontend(t *testing.T, frontendAddr string, targetHost string, targetPort uint16) (string, string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", frontendAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 frontend %s: %v", frontendAddr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	localAddr := c.LocalAddr().String()

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	greetResp := make([]byte, 2)
	if _, err := io.ReadFull(c, greetResp); err != nil {
		t.Fatalf("read greeting resp: %v", err)
	}
	if greetResp[0] != 0x05 || greetResp[1] != 0x00 {
		t.Fatalf("unexpected greeting resp: %v", greetResp)
	}

	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(targetHost)))
	req = append(req, []byte(targetHost)...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], targetPort)
	req = append(req, portBuf[:]...)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write connect req: %v", err)
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatalf("read connect resp hdr: %v", err)
	}
	if hdr[1] != 0x00 {
		t.Fatalf("socks5 connect failed with rep=%d", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		_, _ = io.ReadFull(c, make([]byte, 6))
	case 0x03:
		lb := make([]byte, 1)
		_, _ = io.ReadFull(c, lb)
		_, _ = io.ReadFull(c, make([]byte, int(lb[0])+2))
	case 0x04:
		_, _ = io.ReadFull(c, make([]byte, 18))
	}

	payload, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read payload: %v", err)
	}
	return string(payload), localAddr
}

func TestThreeFrontendsSwitchAndAttribution(t *testing.T) {
	up1, hits1, close1 := startMockSocks5Upstream(t, "upstream-1")
	defer close1()
	up2, hits2, close2 := startMockSocks5Upstream(t, "upstream-2")
	defer close2()

	handler, err := NewBridgeHandler(up1, "127.0.0.1:1053", nil)
	if err != nil {
		t.Fatalf("NewBridgeHandler: %v", err)
	}
	handler.ConfigureFrontend(FrontendTUN, "utun99", true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ruleFe, err := StartSocksFrontend(ctx, FrontendRuleSOCKS, "127.0.0.1:0", handler, 30*time.Second)
	if err != nil {
		t.Fatalf("StartSocksFrontend rule: %v", err)
	}
	defer ruleFe.Close()

	proxyFe, err := StartSocksFrontend(ctx, FrontendProxySOCKS, "127.0.0.1:0", handler, 30*time.Second)
	if err != nil {
		t.Fatalf("StartSocksFrontend proxy: %v", err)
	}
	defer proxyFe.Close()

	ctrlSrv := httptest.NewServer(NewControlMux(handler))
	defer ctrlSrv.Close()

	gotRule, ruleClientAddr := dialViaSocks5Frontend(t, ruleFe.Addr(), "example.com", 443)
	if gotRule != "upstream-1" {
		t.Fatalf("rule frontend expected upstream-1, got %q", gotRule)
	}
	gotProxy, proxyClientAddr := dialViaSocks5Frontend(t, proxyFe.Addr(), "example.org", 8443)
	if gotProxy != "upstream-1" {
		t.Fatalf("proxy frontend expected upstream-1, got %q", gotProxy)
	}
	if hits1.Load() != 2 {
		t.Fatalf("expected 2 hits on upstream-1, got %d", hits1.Load())
	}

	// Verify POST /switch atomically switches all frontends to up2.
	switchBody, _ := json.Marshal(switchRequest{Upstream: up2})
	resp, err := http.Post(ctrlSrv.URL+"/switch", "application/json", bytes.NewReader(switchBody))
	if err != nil {
		t.Fatalf("POST /switch: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /switch status = %d", resp.StatusCode)
	}

	gotRule2, _ := dialViaSocks5Frontend(t, ruleFe.Addr(), "example.com", 443)
	if gotRule2 != "upstream-2" {
		t.Fatalf("rule frontend after switch expected upstream-2, got %q", gotRule2)
	}
	gotProxy2, _ := dialViaSocks5Frontend(t, proxyFe.Addr(), "example.org", 8443)
	if gotProxy2 != "upstream-2" {
		t.Fatalf("proxy frontend after switch expected upstream-2, got %q", gotProxy2)
	}
	if hits2.Load() != 2 {
		t.Fatalf("expected 2 hits on upstream-2, got %d", hits2.Load())
	}

	// Verify GET /status exposes per-frontend stats.
	stResp, err := http.Get(ctrlSrv.URL + "/status")
	if err != nil {
		t.Fatalf("GET /status: %v", err)
	}
	defer stResp.Body.Close()
	var status statusResponse
	if err := json.NewDecoder(stResp.Body).Decode(&status); err != nil {
		t.Fatalf("decode /status: %v", err)
	}
	if status.Upstream != up2 {
		t.Fatalf("status.Upstream = %q, want %q", status.Upstream, up2)
	}
	if status.Frontends[FrontendTUN].Enabled != true || status.Frontends[FrontendTUN].ListenAddr != "utun99" {
		t.Fatalf("unexpected tun frontend stats: %+v", status.Frontends[FrontendTUN])
	}
	if status.Frontends[FrontendRuleSOCKS].TotalConns != 2 {
		t.Fatalf("rule_socks totalConns = %d, want 2", status.Frontends[FrontendRuleSOCKS].TotalConns)
	}
	if status.Frontends[FrontendProxySOCKS].TotalConns != 2 {
		t.Fatalf("proxy_socks totalConns = %d, want 2", status.Frontends[FrontendProxySOCKS].TotalConns)
	}

	// Verify GET /attribution?frontend=... exposes source-IP/port attribution.
	attrResp, err := http.Get(ctrlSrv.URL + "/attribution?frontend=" + FrontendRuleSOCKS)
	if err != nil {
		t.Fatalf("GET /attribution rule_socks: %v", err)
	}
	defer attrResp.Body.Close()
	var attrRule attributionResponse
	if err := json.NewDecoder(attrResp.Body).Decode(&attrRule); err != nil {
		t.Fatalf("decode /attribution: %v", err)
	}
	if attrRule.Count != 2 {
		t.Fatalf("rule_socks attribution count = %d, want 2", attrRule.Count)
	}
	_, ruleClientPortStr, _ := net.SplitHostPort(ruleClientAddr)
	foundClient := false
	for _, e := range attrRule.Entries {
		if e.Frontend != FrontendRuleSOCKS || e.SourceIP != "127.0.0.1" {
			t.Fatalf("unexpected rule_socks attribution entry: %+v", e)
		}
		if ruleClientPortStr != "" && e.SourcePort > 0 {
			foundClient = true
		}
	}
	if !foundClient {
		t.Fatalf("expected non-zero source port for %s", ruleClientAddr)
	}

	attrProxyResp, err := http.Get(ctrlSrv.URL + "/attribution?frontend=" + FrontendProxySOCKS)
	if err != nil {
		t.Fatalf("GET /attribution proxy_socks: %v", err)
	}
	defer attrProxyResp.Body.Close()
	var attrProxy attributionResponse
	if err := json.NewDecoder(attrProxyResp.Body).Decode(&attrProxy); err != nil {
		t.Fatalf("decode proxy /attribution: %v", err)
	}
	if attrProxy.Count != 2 {
		t.Fatalf("proxy_socks attribution count = %d, want 2 (client %s)", attrProxy.Count, proxyClientAddr)
	}
}
