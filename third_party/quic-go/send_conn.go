package quic

import (
	"net"
	"sync/atomic"

	"github.com/metacubex/quic-go/internal/protocol"
	"github.com/metacubex/quic-go/internal/utils"
)

// A sendConn allows sending using a simple Write() on a non-connected packet conn.
type sendConn interface {
	Write(b []byte, gsoSize uint16, ecn protocol.ECN) error
	WriteTo([]byte, net.Addr, packetInfo) error
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	ChangeRemoteAddr(addr net.Addr, info packetInfo)

	capabilities() connCapabilities
}

type remoteAddrInfo struct {
	addr net.Addr
	oob  []byte
}

type sconn struct {
	rawConn

	localAddr net.Addr

	remoteAddrInfo atomic.Pointer[remoteAddrInfo]

	logger utils.Logger

	// If GSO enabled, and we receive a GSO error for this remote address, GSO is disabled.
	gotGSOError atomic.Bool
	// Used to catch the error sometimes returned by the first sendmsg call on Linux,
	// see https://github.com/golang/go/issues/63322.
	wroteFirstPacket atomic.Bool
}

var _ sendConn = &sconn{}

func reserveOOBCapacity(oob []byte) []byte {
	// Reserve 64 bytes of spare capacity so appending UDP_SEGMENT and ECN
	// control messages never reallocates or aliases across swapped remoteAddrInfo.
	buf := make([]byte, len(oob), len(oob)+64)
	copy(buf, oob)
	return buf
}

func sameUDPAddrFamily(a, b net.Addr) bool {
	ua, okA := a.(*net.UDPAddr)
	ub, okB := b.(*net.UDPAddr)
	if !okA || !okB || ua == nil || ub == nil || len(ua.IP) == 0 || len(ub.IP) == 0 {
		return false
	}
	return (ua.IP.To4() != nil) == (ub.IP.To4() != nil)
}

func newSendConn(c rawConn, remote net.Addr, info packetInfo, logger utils.Logger) *sconn {
	localAddr := c.LocalAddr()
	if info.addr.IsValid() {
		if udpAddr, ok := localAddr.(*net.UDPAddr); ok {
			addrCopy := *udpAddr
			addrCopy.IP = info.addr.AsSlice()
			localAddr = &addrCopy
		}
	}

	oob := reserveOOBCapacity(info.OOB())
	sc := &sconn{
		rawConn:   c,
		localAddr: localAddr,
		logger:    logger,
	}
	sc.remoteAddrInfo.Store(&remoteAddrInfo{
		addr: remote,
		oob:  oob,
	})
	return sc
}

func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	ai := c.remoteAddrInfo.Load()
	err := c.writePacket(p, ai.addr, ai.oob, gsoSize, ecn)
	if err != nil && isGSOError(err) {
		// disable GSO for future calls on this path
		c.gotGSOError.Store(true)
		if c.logger.Debug() {
			c.logger.Debugf("GSO failed when sending to %s", ai.addr)
		}
		// send out the packets one by one
		for len(p) > 0 {
			l := min(len(p), int(gsoSize))
			if err := c.writePacket(p[:l], ai.addr, ai.oob, 0, ecn); err != nil {
				return err
			}
			p = p[l:]
		}
		return nil
	}
	return err
}

func (c *sconn) writePacket(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) error {
	_, err := c.WritePacket(p, addr, oob, gsoSize, ecn)
	if err != nil && !c.wroteFirstPacket.Load() && isPermissionError(err) {
		_, err = c.WritePacket(p, addr, oob, gsoSize, ecn)
	}
	c.wroteFirstPacket.Store(true)
	return err
}

func (c *sconn) WriteTo(b []byte, addr net.Addr, info packetInfo) error {
	_, err := c.WritePacket(b, addr, info.OOB(), 0, protocol.ECNUnsupported)
	return err
}

func (c *sconn) capabilities() connCapabilities {
	capabilities := c.rawConn.capabilities()
	if capabilities.GSO {
		capabilities.GSO = !c.gotGSOError.Load()
	}
	return capabilities
}

func (c *sconn) ChangeRemoteAddr(addr net.Addr, info packetInfo) {
	prev := c.remoteAddrInfo.Load()
	if prev == nil || !udpAddrsSameIP(prev.addr, addr) {
		c.gotGSOError.Store(false)
	}
	c.remoteAddrInfo.Store(&remoteAddrInfo{
		addr: addr,
		oob:  reserveOOBCapacity(info.OOB()),
	})
}

func (c *sconn) SetRemoteAddr(addr net.Addr) {
	for {
		ai := c.remoteAddrInfo.Load()
		var oob []byte
		if ai != nil && len(ai.oob) > 0 && sameUDPAddrFamily(ai.addr, addr) {
			oob = reserveOOBCapacity(ai.oob)
		} else {
			oob = make([]byte, 0, 64)
		}
		newAi := &remoteAddrInfo{
			addr: addr,
			oob:  oob,
		}
		if c.remoteAddrInfo.CompareAndSwap(ai, newAi) {
			if ai == nil || !udpAddrsSameIP(ai.addr, addr) {
				c.gotGSOError.Store(false)
			}
			return
		}
	}
}

func (c *sconn) RemoteAddr() net.Addr { return c.remoteAddrInfo.Load().addr }
func (c *sconn) LocalAddr() net.Addr  { return c.localAddr }
