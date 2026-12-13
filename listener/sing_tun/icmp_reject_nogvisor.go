//go:build !with_gvisor

package sing_tun

import tun "github.com/metacubex/sing-tun"

func writeTunIPPacket(tunIf tun.Tun, ipVersion int, rawIP []byte) error {
	return writeTunIPPacketFallback(tunIf, ipVersion, rawIP)
}
