package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type statusResponse struct {
	OK            bool   `json:"ok"`
	Upstream      string `json:"upstream"`
	ActiveConns   int64  `json:"activeConns"`
	TotalSwitches int64  `json:"totalSwitches"`
}

type switchRequest struct {
	Upstream string `json:"upstream"`
}

type errorResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

func NewControlMux(handler *BridgeHandler) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, statusResponse{
			OK:            true,
			Upstream:      handler.Upstream(),
			ActiveConns:   handler.ActiveConns(),
			TotalSwitches: handler.TotalSwitches(),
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
		writeJSON(w, http.StatusOK, statusResponse{
			OK:            true,
			Upstream:      handler.Upstream(),
			ActiveConns:   handler.ActiveConns(),
			TotalSwitches: handler.TotalSwitches(),
		})
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
