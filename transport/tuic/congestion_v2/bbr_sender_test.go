package congestion

import (
	"testing"

	"github.com/metacubex/quic-go/congestion"
	"github.com/stretchr/testify/require"
)

func TestBbrSenderStandardProfileDisablesStartupAckAggregationAndCWND32(t *testing.T) {
	const datagramSize congestion.ByteCount = 1350

	for _, prof := range []Profile{"", ProfileStandard} {
		cfg := configForProfile(prof)
		require.False(t, cfg.enableAckAggregationStartup)
		require.False(t, cfg.expireAckAggregationStartup)

		sender := NewBbrSender(datagramSize, 32, prof)
		require.Equal(t, congestion.ByteCount(32)*datagramSize, sender.initialCongestionWindow)
		require.Equal(t, congestion.ByteCount(32)*datagramSize, sender.GetCongestionWindow())
		require.Equal(t, 2.0, sender.congestionWindowGainConstant)
		require.False(t, sender.enableAckAggregationDuringStartup)
		require.False(t, sender.expireAckAggregationInStartup)
	}

	aggressive := NewBbrSender(datagramSize, 32, ProfileAggressive)
	require.Equal(t, 2.5, aggressive.congestionWindowGainConstant)
	require.True(t, aggressive.enableAckAggregationDuringStartup)
	require.True(t, aggressive.expireAckAggregationInStartup)

	conservative := NewBbrSender(datagramSize, 32, ProfileConservative)
	require.Equal(t, 1.75, conservative.congestionWindowGainConstant)
	require.False(t, conservative.enableAckAggregationDuringStartup)
	require.False(t, conservative.expireAckAggregationInStartup)
}
