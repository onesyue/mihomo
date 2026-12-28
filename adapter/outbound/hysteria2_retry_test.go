package outbound

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/dialattempt"
	"github.com/metacubex/mihomo/common/probestage"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestHysteria2PreStreamFailuresCarryBeforeApplicationDataProofAndMirrorProbeWaterfall(t *testing.T) {
	blackholeUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer blackholeUDP.Close()
	port := blackholeUDP.LocalAddr().(*net.UDPAddr).Port

	hy2, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-cold-blackhole",
		Server:         "127.0.0.1",
		Port:           port,
		Password:       "test-secret",
		SkipCertVerify: true,
	})
	require.NoError(t, err)
	defer hy2.Close()
	require.True(t, hy2.SupportsSafeDialRetry())

	t.Run("cold_quic_timeout_carries_proof_and_mirrors_connect_waterfall", func(t *testing.T) {
		baseCtx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer cancel()
		probeCtx, stages := probestage.New(baseCtx)

		_, derr := hy2.DialContext(probeCtx, &C.Metadata{
			NetWork: C.TCP,
			Host:    "target.example",
			DstPort: 443,
		})
		require.Error(t, derr)
		require.ErrorIs(t, derr, context.DeadlineExceeded)
		require.True(t, dialattempt.ProvenBeforeApplicationData(derr),
			"cold HY2 pre-stream QUIC timeout must carry BeforeApplicationData proof")
		require.True(t, stages.HasWaterfall(),
			"cold HY2 decoupled offer must mirror waterfall stages back to caller probe trace")
		wf := stages.Waterfall()
		require.Equal(t, probestage.WaterfallConnect, wf.LastPhase)
		require.NotNil(t, wf.DNSMS)
	})

	t.Run("cold_udp_listen_packet_carries_proof", func(t *testing.T) {
		hy2UDP, uerr := NewHysteria2(Hysteria2Option{
			Name:           "hy2-cold-udp",
			Server:         "127.0.0.1",
			Port:           port,
			Password:       "test-secret",
			SkipCertVerify: true,
		})
		require.NoError(t, uerr)
		defer hy2UDP.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		_, perr := hy2UDP.ListenPacketContext(ctx, &C.Metadata{
			NetWork: C.UDP,
			DstIP:   netip.MustParseAddr("1.1.1.1"),
			DstPort: 53,
		})
		require.Error(t, perr)
		require.True(t, dialattempt.ProvenBeforeApplicationData(perr))
	})

	t.Run("chained_hy2_stays_unmarked", func(t *testing.T) {
		chained, cerr := NewHysteria2(Hysteria2Option{
			BasicOption:    BasicOption{DialerProxy: "upstream-hop"},
			Name:           "hy2-chained",
			Server:         "127.0.0.1",
			Port:           port,
			Password:       "test-secret",
			SkipCertVerify: true,
		})
		require.NoError(t, cerr)
		defer chained.Close()
		require.False(t, chained.SupportsSafeDialRetry())

		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer cancel()
		_, derr := chained.DialContext(ctx, &C.Metadata{
			NetWork: C.TCP,
			Host:    "target.example",
			DstPort: 443,
		})
		require.Error(t, derr)
		require.False(t, dialattempt.ProvenBeforeApplicationData(derr))
	})
}
