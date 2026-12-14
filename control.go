package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/pprof"
	"strconv"
	"strings"
	"time"
)

type FrontendStats struct {
	Name        string `json:"name"`
	ListenAddr  string `json:"listenAddr,omitempty"`
	Enabled     bool   `json:"enabled"`
	ActiveConns int64  `json:"activeConns"`
	TotalConns  int64  `json:"totalConns"`
}

type statusResponse struct {
	OK            bool                     `json:"ok"`
	Upstream      string                   `json:"upstream"`
	ActiveConns   int64                    `json:"activeConns"`
	TotalSwitches int64                    `json:"totalSwitches"`
	Frontends     map[string]FrontendStats `json:"frontends"`
}

type attributionResponse struct {
	OK      bool               `json:"ok"`
	Count   int                `json:"count"`
	Entries []AttributionEntry `json:"entries"`
}

type switchRequest struct {
	Upstream string `json:"upstream"`
}

type errorResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

func buildStatusResponse(handler *BridgeHandler) statusResponse {
	return statusResponse{
		OK:            true,
		Upstream:      handler.Upstream(),
		ActiveConns:   handler.ActiveConns(),
		TotalSwitches: handler.TotalSwitches(),
		Frontends:     handler.FrontendStats(),
	}
}

func NewControlMux(handler *BridgeHandler) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, buildStatusResponse(handler))
	})

	mux.HandleFunc("GET /attribution", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var portPtr *uint16
		if rawPort := strings.TrimSpace(q.Get("port")); rawPort != "" {
			parsed, err := strconv.ParseUint(rawPort, 10, 16)
			if err != nil || parsed == 0 {
				writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "invalid port query parameter"})
				return
			}
			p := uint16(parsed)
			portPtr = &p
		}
		limit := 0
		if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
			parsed, err := strconv.Atoi(rawLimit)
			if err != nil || parsed < 0 {
				writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "invalid limit query parameter"})
				return
			}
			limit = parsed
		}
		frontend := strings.TrimSpace(q.Get("frontend"))
		entries := handler.AttributionFiltered(portPtr, frontend, limit)
		writeJSON(w, http.StatusOK, attributionResponse{
			OK:      true,
			Count:   len(entries),
			Entries: entries,
		})
	})

	mux.HandleFunc("POST /switch", func(w http.ResponseWriter, r *http.Request) {
		var req switchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "invalid json body"})
			return
		}
		if err := handler.SetUpstreamChecked(req.Upstream, 2*time.Second); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, ErrUpstreamUnreachable) {
				status = http.StatusBadGateway
			}
			writeJSON(w, status, errorResponse{OK: false, Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, buildStatusResponse(handler))
	})

	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
