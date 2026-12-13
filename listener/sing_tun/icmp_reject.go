package sing_tun

import (
	"encoding/binary"
	"math"
	"net/netip"
	"sync"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/checksum"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/mihomo/log"
	tun "github.com/metacubex/sing-tun"
)

const (
	icmpRejectDefaultTTL      = 64
	maxICMPv4QuotedUDPPayload = 8
	maxICMPv6QuotedUDPPayload = 64

	defaultUDPRejectRatePerSec = 500
	defaultUDPRejectBurst      = 128
)

var ipv4LimitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

type udpRejectLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	tokens     float64
	last       time.Time
}

func newUDPRejectLimiter(ratePerSec, burst float64) *udpRejectLimiter {
	return &udpRejectLimiter{
		ratePerSec: ratePerSec,
		burst:      burst,
		tokens:     burst,
	}
}

func newDefaultUDPRejectLimiter() *udpRejectLimiter {
	return newUDPRejectLimiter(defaultUDPRejectRatePerSec, defaultUDPRejectBurst)
}

func (r *udpRejectLimiter) allow(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.last.IsZero() {
		if elapsed := now.Sub(r.last).Seconds(); elapsed > 0 {
			r.tokens = min(r.burst, r.tokens+elapsed*r.ratePerSec)
		}
	}
	r.last = now
	if r.tokens < 1 {
		return false
	}
	r.tokens -= 1
	return true
}

func (l *Listener) rejectUDPPacket(src, dst netip.AddrPort, payload []byte) bool {
	if l == nil {
		return false
	}
	rawIP, ipVersion, ok := buildICMPPortUnreachablePacket(src, dst, payload, l.options.Inet4Address)
	if !ok {
		return false
	}
	if l.rejectLimiter != nil && !l.rejectLimiter.allow(time.Now()) {
		return false
	}

	l.tunWriteMu.RLock()
	defer l.tunWriteMu.RUnlock()
	if l.closed || l.tunIf == nil {
		return false
	}
	if err := writeTunIPPacket(l.tunIf, ipVersion, rawIP); err != nil {
		log.Debugln("[TUN] write UDP reject ICMP (%s -> %s) failed: %v", dst, src, err)
		return false
	}
	return true
}

func canSendICMPPortUnreachable(src, dst netip.AddrPort, ipv4Subnets []netip.Prefix) bool {
	if !src.IsValid() || !dst.IsValid() || src.Port() == 0 || dst.Port() == 0 {
		return false
	}
	srcAddr := src.Addr().Unmap()
	dstAddr := dst.Addr().Unmap()
	if !srcAddr.IsValid() || !dstAddr.IsValid() || srcAddr.Is4() != dstAddr.Is4() {
		return false
	}
	if srcAddr.IsUnspecified() || dstAddr.IsUnspecified() || srcAddr.IsMulticast() || dstAddr.IsMulticast() {
		return false
	}
	if srcAddr.Is4() {
		s4 := srcAddr.As4()
		d4 := dstAddr.As4()
		// Exclude 0.0.0.0/8 ("this network") and 255.255.255.255 limited broadcast.
		if s4[0] == 0 || d4[0] == 0 || srcAddr == ipv4LimitedBroadcast || dstAddr == ipv4LimitedBroadcast {
			return false
		}
		for _, prefix := range ipv4Subnets {
			if bcast, ok := ipv4DirectedBroadcast(prefix); ok {
				if srcAddr == bcast || dstAddr == bcast {
					return false
				}
			}
		}
	}
	return true
}

func ipv4DirectedBroadcast(prefix netip.Prefix) (netip.Addr, bool) {
	addr := prefix.Addr().Unmap()
	bits := prefix.Bits()
	// Per RFC 3021, /31 and /32 prefixes have no subnet directed broadcast address.
	if !addr.Is4() || bits < 1 || bits > 30 {
		return netip.Addr{}, false
	}
	a4 := addr.As4()
	ipVal := binary.BigEndian.Uint32(a4[:])
	hostMask := uint32(1)<<(32-bits) - 1
	var bcast [4]byte
	binary.BigEndian.PutUint32(bcast[:], ipVal|hostMask)
	return netip.AddrFrom4(bcast), true
}

func buildICMPPortUnreachablePacket(src, dst netip.AddrPort, payload []byte, ipv4Subnets []netip.Prefix) ([]byte, int, bool) {
	if !canSendICMPPortUnreachable(src, dst, ipv4Subnets) {
		return nil, 0, false
	}
	srcUnmapped := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	dstUnmapped := netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	if srcUnmapped.Addr().Is4() {
		return buildICMPv4PortUnreachable(srcUnmapped, dstUnmapped, payload), header.IPv4Version, true
	}
	return buildICMPv6PortUnreachable(srcUnmapped, dstUnmapped, payload), header.IPv6Version, true
}

func buildICMPv4PortUnreachable(src, dst netip.AddrPort, payload []byte) []byte {
	srcAddr := tcpip.AddrFrom4(src.Addr().As4())
	dstAddr := tcpip.AddrFrom4(dst.Addr().As4())

	origPayloadLen := min(len(payload), header.UDPMaximumSize-header.IPv4MinimumSize-header.UDPMinimumSize)
	origUDPLen := uint16(header.UDPMinimumSize + origPayloadLen)
	origIPTotalLen := uint16(header.IPv4MinimumSize + int(origUDPLen))

	quotedPayload := payload[:min(origPayloadLen, maxICMPv4QuotedUDPPayload)]
	innerLen := header.IPv4MinimumSize + header.UDPMinimumSize + len(quotedPayload)
	totalLen := header.IPv4MinimumSize + header.ICMPv4MinimumSize + innerLen

	pkt := make([]byte, totalLen)
	outerIP := header.IPv4(pkt[:header.IPv4MinimumSize])
	outerIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         icmpRejectDefaultTTL,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     dstAddr,
		DstAddr:     srcAddr,
	})
	outerIP.SetChecksum(^outerIP.CalculateChecksum())

	icmp4 := header.ICMPv4(pkt[header.IPv4MinimumSize:])
	icmp4.SetType(header.ICMPv4DstUnreachable)
	icmp4.SetCode(header.ICMPv4PortUnreachable)

	icmpPayload := icmp4.Payload()
	innerIP := header.IPv4(icmpPayload[:header.IPv4MinimumSize])
	innerIP.Encode(&header.IPv4Fields{
		TotalLength: origIPTotalLen,
		TTL:         icmpRejectDefaultTTL,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     srcAddr,
		DstAddr:     dstAddr,
	})
	innerIP.SetChecksum(^innerIP.CalculateChecksum())

	innerUDP := header.UDP(icmpPayload[header.IPv4MinimumSize : header.IPv4MinimumSize+header.UDPMinimumSize])
	encodeOriginalUDPHeader(innerUDP, srcAddr, dstAddr, src.Port(), dst.Port(), origUDPLen, payload[:origPayloadLen])
	copy(icmpPayload[header.IPv4MinimumSize+header.UDPMinimumSize:], quotedPayload)

	icmp4.SetChecksum(header.ICMPv4Checksum(icmp4[:header.ICMPv4MinimumSize], checksum.Checksum(icmpPayload, 0)))
	return pkt
}

func buildICMPv6PortUnreachable(src, dst netip.AddrPort, payload []byte) []byte {
	srcAddr := tcpip.AddrFrom16(src.Addr().As16())
	dstAddr := tcpip.AddrFrom16(dst.Addr().As16())

	origPayloadLen := min(len(payload), header.UDPMaximumSize-header.UDPMinimumSize)
	origUDPLen := uint16(header.UDPMinimumSize + origPayloadLen)

	maxQuoted := min(maxICMPv6QuotedUDPPayload, header.IPv6MinimumMTU-header.IPv6MinimumSize-header.ICMPv6DstUnreachableMinimumSize-header.IPv6MinimumSize-header.UDPMinimumSize)
	quotedPayload := payload[:min(origPayloadLen, maxQuoted)]
	innerLen := header.IPv6MinimumSize + header.UDPMinimumSize + len(quotedPayload)
	outerPayloadLen := header.ICMPv6DstUnreachableMinimumSize + innerLen

	pkt := make([]byte, header.IPv6MinimumSize+outerPayloadLen)
	outerIP := header.IPv6(pkt[:header.IPv6MinimumSize])
	outerIP.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(outerPayloadLen),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          icmpRejectDefaultTTL,
		SrcAddr:           dstAddr,
		DstAddr:           srcAddr,
	})

	icmp6 := header.ICMPv6(pkt[header.IPv6MinimumSize:])
	icmp6.SetType(header.ICMPv6DstUnreachable)
	icmp6.SetCode(header.ICMPv6PortUnreachable)

	icmpPayload := icmp6.Payload()
	innerIP := header.IPv6(icmpPayload[:header.IPv6MinimumSize])
	innerIP.Encode(&header.IPv6Fields{
		PayloadLength:     origUDPLen,
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          icmpRejectDefaultTTL,
		SrcAddr:           srcAddr,
		DstAddr:           dstAddr,
	})

	innerUDP := header.UDP(icmpPayload[header.IPv6MinimumSize : header.IPv6MinimumSize+header.UDPMinimumSize])
	encodeOriginalUDPHeader(innerUDP, srcAddr, dstAddr, src.Port(), dst.Port(), origUDPLen, payload[:origPayloadLen])
	copy(icmpPayload[header.IPv6MinimumSize+header.UDPMinimumSize:], quotedPayload)

	icmp6.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      icmp6[:header.ICMPv6DstUnreachableMinimumSize],
		Src:         dstAddr,
		Dst:         srcAddr,
		PayloadCsum: checksum.Checksum(icmpPayload, 0),
		PayloadLen:  len(icmpPayload),
	}))
	return pkt
}

func encodeOriginalUDPHeader(udpHdr header.UDP, srcAddr, dstAddr tcpip.Address, srcPort, dstPort, udpLen uint16, fullPayload []byte) {
	udpHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  udpLen,
	})
	partial := header.PseudoHeaderChecksum(header.UDPProtocolNumber, srcAddr, dstAddr, udpLen)
	partial = checksum.Checksum(fullPayload, partial)
	udpCsum := ^udpHdr.CalculateChecksum(partial)
	if udpCsum == 0 {
		udpCsum = math.MaxUint16
	}
	udpHdr.SetChecksum(udpCsum)
}

func writeTunIPPacketFallback(tunIf tun.Tun, ipVersion int, rawIP []byte) error {
	frontHeadroom := 0
	if linuxTUN, ok := tunIf.(tun.LinuxTUN); ok {
		frontHeadroom = linuxTUN.FrontHeadroom()
	}
	prefixLen := frontHeadroom + tun.PacketOffset
	if prefixLen == 0 {
		_, err := tunIf.Write(rawIP)
		return err
	}
	framed := make([]byte, prefixLen+len(rawIP))
	if tun.PacketOffset > 0 {
		tun.PacketFillHeader(framed[frontHeadroom:prefixLen], ipVersion)
	}
	copy(framed[prefixLen:], rawIP)
	_, err := tunIf.Write(framed)
	return err
}
