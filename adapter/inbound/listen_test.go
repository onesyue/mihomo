package inbound

import (
	"testing"

	"github.com/metacubex/mihomo/component/mptcp"
	"github.com/stretchr/testify/require"
)

func TestListenConfigSetMultipathTCPOverridesGlobalMPTCP(t *testing.T) {
	prev := MPTCP()
	t.Cleanup(func() { SetMPTCP(prev) })

	SetMPTCP(true)
	defaultLC := NewListenConfig()
	require.True(t, mptcp.GetNetListenConfig(&defaultLC.newListenConfig().ListenConfig))

	disabledLC := NewListenConfig()
	disabledLC.SetMultipathTCP(false)
	require.False(t, mptcp.GetNetListenConfig(&disabledLC.newListenConfig().ListenConfig),
		"explicit SetMultipathTCP(false) must override global mptcp=true")
}
