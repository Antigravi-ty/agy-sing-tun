//go:build darwin

package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

const (
	xsoSocket = 0x001
	xsoInPCB  = 0x010
)

func resolveFlowProcess(proto string, source M.Socksaddr, destination M.Socksaddr) (int, string) {
	if !source.Addr.IsValid() || source.Port == 0 {
		return 0, ""
	}
	mib := "net.inet.tcp.pcblist_n"
	if proto == "udp" {
		mib = "net.inet.udp.pcblist_n"
	}
	raw, err := unix.SysctlRaw(mib)
	if err != nil || len(raw) < 24 {
		return 0, ""
	}
	pid := findPIDInPCBListN(raw, proto == "udp", source.Addr, source.Port, destination.Addr, destination.Port)
	if pid <= 0 {
		return 0, ""
	}
	return pid, lookupProcessPathDarwin(pid)
}

func findPIDInPCBListN(buf []byte, isUDP bool, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) int {
	// Skip initial struct xinpgen (first 4 bytes hold xig_len, typically 24).
	if len(buf) < 8 {
		return 0
	}
	hdrLen := int(binary.LittleEndian.Uint32(buf[0:4]))
	if hdrLen < 24 || hdrLen > len(buf) {
		return 0
	}
	off := hdrLen
	var (
		curPID       int
		bestWildcard int
	)
	for off+8 <= len(buf) {
		itemLen := int(binary.LittleEndian.Uint32(buf[off : off+4]))
		if itemLen < 8 || off+itemLen > len(buf) {
			break
		}
		kind := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		item := buf[off : off+itemLen]
		off += itemLen

		switch kind {
		case xsoSocket:
			curPID = 0
			if len(item) >= 68 {
				pid := int(int32(binary.LittleEndian.Uint32(item[64:68])))
				if pid <= 0 && len(item) >= 72 {
					pid = int(int32(binary.LittleEndian.Uint32(item[68:72])))
				}
				if pid > 0 {
					curPID = pid
				}
			}
		case xsoInPCB:
			if curPID <= 0 || len(item) < 84 {
				continue
			}
			fPort := binary.BigEndian.Uint16(item[16:18])
			lPort := binary.BigEndian.Uint16(item[18:20])
			if lPort != srcPort {
				continue
			}
			vflag := item[48]
			var lAddr, fAddr netip.Addr
			if vflag&0x01 != 0 {
				lAddr = netip.AddrFrom4([4]byte(item[80:84]))
				fAddr = netip.AddrFrom4([4]byte(item[64:68]))
			} else if vflag&0x02 != 0 {
				lAddr = netip.AddrFrom16([16]byte(item[68:84]))
				fAddr = netip.AddrFrom16([16]byte(item[52:68]))
			} else {
				continue
			}
			if lAddr == srcAddr && fPort == dstPort && fAddr == dstAddr {
				return curPID
			}
			if isUDP && (lAddr.IsUnspecified() || lAddr == srcAddr) && fPort == 0 && fAddr.IsUnspecified() {
				bestWildcard = curPID
			}
		}
	}
	return bestWildcard
}

func lookupProcessPathDarwin(pid int) string {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(raw) <= 4 {
		return ""
	}
	rest := raw[4:]
	end := bytes.IndexByte(rest, 0)
	if end <= 0 {
		return ""
	}
	return string(rest[:end])
}
