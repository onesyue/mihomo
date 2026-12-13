//go:build with_gvisor

package sing_tun

import (
	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	tun "github.com/metacubex/sing-tun"
)

func writeTunIPPacket(tunIf tun.Tun, ipVersion int, rawIP []byte) error {
	if gTun, ok := tunIf.(tun.GVisorTun); ok {
		proto := tcpip.NetworkProtocolNumber(header.IPv4ProtocolNumber)
		if ipVersion == header.IPv6Version {
			proto = header.IPv6ProtocolNumber
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(rawIP),
		})
		pkt.NetworkProtocolNumber = proto
		defer pkt.DecRef()
		_, err := gTun.WritePacket(pkt)
		return err
	}
	return writeTunIPPacketFallback(tunIf, ipVersion, rawIP)
}
