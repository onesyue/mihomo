package congestion

import (
	"testing"

	"github.com/metacubex/quic-go/congestion"
	"github.com/stretchr/testify/require"
)

func TestBbrSenderStandardProfileEnablesStartupAckAggregationAndCWND64(t *testing.T) {
	const datagramSize congestion.ByteCount = 1350

	for _, prof := range []Profile{"", ProfileStandard} {
		sender := NewBbrSender(datagramSize, 64, prof)
		require.Equal(t, congestion.ByteCount(64)*datagramSize, sender.initialCongestionWindow)
		require.Equal(t, congestion.ByteCount(64)*datagramSize, sender.GetCongestionWindow())
		require.Equal(t, 2.0, sender.congestionWindowGainConstant)
		require.True(t, sender.enableAckAggregationDuringStartup)
		require.True(t, sender.expireAckAggregationInStartup)
	}

	iosSender := NewBbrSender(datagramSize, 48, ProfileStandard)
	require.Equal(t, congestion.ByteCount(48)*datagramSize, iosSender.initialCongestionWindow)
	require.Equal(t, congestion.ByteCount(48)*datagramSize, iosSender.GetCongestionWindow())

	conservative := NewBbrSender(datagramSize, 64, ProfileConservative)
	require.Equal(t, 1.75, conservative.congestionWindowGainConstant)
	require.False(t, conservative.enableAckAggregationDuringStartup)
}
