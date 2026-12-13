package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDefaultFakeIPFilterForWindowsConnectivityChecks(t *testing.T) {
	filter := DefaultRawConfig().DNS.FakeIPFilter
	for _, host := range []string{"dns.msftncsi.com", "www.msftncsi.com", "www.msftconnecttest.com"} {
		require.Contains(t, filter, host)
	}
	require.NotContains(t, filter, "dns.msftnsci.com")
	require.NotContains(t, filter, "www.msftnsci.com")
}
