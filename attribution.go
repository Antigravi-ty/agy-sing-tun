package main

import (
	"context"
	"net"
	"sort"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	attributionMaxEntries = 4096
	attributionClosedTTL  = 5 * time.Minute
)

// AttributionEntry maps an ephemeral 127.0.0.1 source port (seen by sing-box)
// back to the original TUN flow and macOS process metadata.
type AttributionEntry struct {
	EphemeralPort uint16 `json:"ephemeralPort"`
	Frontend      string `json:"frontend,omitempty"`
	Proto         string `json:"proto"`
	SourceIP      string `json:"sourceIp"`
	SourcePort    uint16 `json:"sourcePort"`
	DstIP         string `json:"dstIp"`
	DstPort       uint16 `json:"dstPort"`
	PID           int    `json:"pid"`
	ProcessPath   string `json:"processPath"`
	StartedAtMs   int64  `json:"startedAtMs"`
	ClosedAtMs    *int64 `json:"closedAtMs,omitempty"`
}

// AttributionStore is a bounded, thread-safe store of active and recently closed flows.
type AttributionStore struct {
	mu         sync.RWMutex
	entries    map[uint16]AttributionEntry
	maxEntries int
	closedTTL  time.Duration
	nowFn      func() time.Time
}

func NewAttributionStore() *AttributionStore {
	return &AttributionStore{
		entries:    make(map[uint16]AttributionEntry),
		maxEntries: attributionMaxEntries,
		closedTTL:  attributionClosedTTL,
		nowFn:      time.Now,
	}
}

func (s *AttributionStore) pruneLocked(now time.Time) {
	cutoffMs := now.Add(-s.closedTTL).UnixMilli()
	for port, entry := range s.entries {
		if entry.ClosedAtMs != nil && *entry.ClosedAtMs <= cutoffMs {
			delete(s.entries, port)
		}
	}
}

func (s *AttributionStore) evictOneLocked() {
	var (
		victimPort uint16
		hasVictim  bool
		victimTS   int64
		victimDone bool
	)
	for port, entry := range s.entries {
		isClosed := entry.ClosedAtMs != nil
		ts := entry.StartedAtMs
		if isClosed {
			ts = *entry.ClosedAtMs
		}
		if !hasVictim ||
			(isClosed && !victimDone) ||
			(isClosed == victimDone && ts < victimTS) {
			victimPort = port
			hasVictim = true
			victimTS = ts
			victimDone = isClosed
		}
	}
	if hasVictim {
		delete(s.entries, victimPort)
	}
}

func (s *AttributionStore) RecordOpen(entry AttributionEntry) {
	now := s.nowFn()
	if entry.StartedAtMs == 0 {
		entry.StartedAtMs = now.UnixMilli()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	if _, exists := s.entries[entry.EphemeralPort]; !exists {
		for len(s.entries) >= s.maxEntries {
			s.evictOneLocked()
		}
	}
	s.entries[entry.EphemeralPort] = entry
}

func (s *AttributionStore) MarkClosed(ephemeralPort uint16) {
	if ephemeralPort == 0 {
		return
	}
	now := s.nowFn()
	closedMs := now.UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry, ok := s.entries[ephemeralPort]; ok {
		entry.ClosedAtMs = &closedMs
		s.entries[ephemeralPort] = entry
	}
	s.pruneLocked(now)
}

func (s *AttributionStore) Query(port *uint16, limit int) []AttributionEntry {
	return s.QueryFiltered(port, "", limit)
}

func (s *AttributionStore) QueryFiltered(port *uint16, frontend string, limit int) []AttributionEntry {
	now := s.nowFn()
	s.mu.Lock()
	s.pruneLocked(now)
	if port != nil {
		entry, ok := s.entries[*port]
		s.mu.Unlock()
		if !ok || (frontend != "" && entry.Frontend != frontend) {
			return []AttributionEntry{}
		}
		return []AttributionEntry{entry}
	}
	out := make([]AttributionEntry, 0, len(s.entries))
	for _, entry := range s.entries {
		if frontend != "" && entry.Frontend != frontend {
			continue
		}
		out = append(out, entry)
	}
	s.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAtMs != out[j].StartedAtMs {
			return out[i].StartedAtMs > out[j].StartedAtMs
		}
		return out[i].EphemeralPort < out[j].EphemeralPort
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

type portRecorderKey struct{}

type portRecorder func(network string, localPort uint16)

func withPortRecorder(ctx context.Context, fn portRecorder) context.Context {
	return context.WithValue(ctx, portRecorderKey{}, fn)
}

func extractLocalPort(addr net.Addr) uint16 {
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a != nil && a.Port > 0 && a.Port <= 65535 {
			return uint16(a.Port)
		}
	case *net.UDPAddr:
		if a != nil && a.Port > 0 && a.Port <= 65535 {
			return uint16(a.Port)
		}
	}
	if addr != nil {
		parsed := M.ParseSocksaddr(addr.String())
		if parsed.Port > 0 {
			return parsed.Port
		}
	}
	return 0
}

type trackingDialer struct {
	base N.Dialer
}

func (d *trackingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.base.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	if rec, ok := ctx.Value(portRecorderKey{}).(portRecorder); ok && rec != nil {
		if port := extractLocalPort(conn.LocalAddr()); port > 0 {
			rec(N.NetworkName(network), port)
		}
	}
	return conn, nil
}

func (d *trackingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	pc, err := d.base.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	if rec, ok := ctx.Value(portRecorderKey{}).(portRecorder); ok && rec != nil {
		if port := extractLocalPort(pc.LocalAddr()); port > 0 {
			rec(N.NetworkUDP, port)
		}
	}
	return pc, nil
}
