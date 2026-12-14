package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestControlDebugPprof(t *testing.T) {
	addrA, stopA := startMockSocks5Echo(t, "A")
	defer stopA()

	h, err := NewBridgeHandler(addrA, "127.0.0.1:1053", nil)
	if err != nil {
		t.Fatalf("NewBridgeHandler failed: %v", err)
	}
	mux := NewControlMux(h)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /debug/pprof/, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "goroutine") {
		t.Fatalf("expected pprof index HTML to contain goroutine, got %q", rec.Body.String())
	}

	cmdRec := httptest.NewRecorder()
	mux.ServeHTTP(cmdRec, httptest.NewRequest(http.MethodGet, "/debug/pprof/cmdline", nil))
	if cmdRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /debug/pprof/cmdline, got %d", cmdRec.Code)
	}
}
