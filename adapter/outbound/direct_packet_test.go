package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// These allocator tests exercise only address selection and ownership. They send no datagrams.
type directTestSocket struct {
	net.PacketConn
	addr   net.Addr
	closes int
}

func (p *directTestSocket) LocalAddr() net.Addr { return p.addr }
func (p *directTestSocket) Close() error        { p.closes++; return nil }

type directTestAllocator struct {
	C.Dialer
	allocate func(context.Context, string, string, netip.AddrPort) (net.PacketConn, error)
}

func (a directTestAllocator) ListenPacket(ctx context.Context, network, address string, dest netip.AddrPort) (net.PacketConn, error) {
	return a.allocate(ctx, network, address, dest)
}

func TestDirectPacketAllocation(t *testing.T) {
	const src = 54001
	meta := &C.Metadata{SrcPort: src, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443}
	denied := errors.New("allocation failed")
	apple := runtime.GOOS == "darwin" || runtime.GOOS == "ios"
	for _, tc := range []struct {
		name                string
		firstAddress        net.Addr
		firstErr, secondErr error
	}{
		{"distinct port", &net.UDPAddr{Port: src + 2}, nil, nil},
		{"address without port", &net.IPAddr{}, nil, nil},
		{"first allocation error", nil, denied, nil},
		{"replacement", &net.UDPAddr{Port: src}, nil, nil},
		{"replacement allocation error", &net.UDPAddr{Port: src}, nil, denied},
		{"canceled replacement", &net.UDPAddr{Port: src}, nil, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			first := &directTestSocket{addr: tc.firstAddress}
			second := &directTestSocket{addr: &net.UDPAddr{Port: src + 1}}
			calls := 0
			allocate := directTestAllocator{allocate: func(actual context.Context, network, address string, dest netip.AddrPort) (net.PacketConn, error) {
				calls++
				require.Equal(t, ctx, actual)
				require.Equal(t, "udp", network)
				require.Empty(t, address)
				require.Equal(t, meta.AddrPort(), dest)
				if calls == 1 {
					if tc.firstErr != nil {
						return nil, tc.firstErr
					}
					return first, nil
				}
				require.Equal(t, 2, calls)
				require.Zero(t, first.closes)
				if tc.secondErr == context.Canceled {
					cancel()
					return nil, actual.Err()
				}
				if tc.secondErr != nil {
					return nil, tc.secondErr
				}
				return second, nil
			}}
			got, err := listenDirectPacket(ctx, allocate, meta)
			if tc.firstErr != nil {
				require.ErrorIs(t, err, tc.firstErr)
				require.Nil(t, got)
				require.Equal(t, 1, calls)
				return
			}
			a, hasPort := tc.firstAddress.(*net.UDPAddr)
			if apple && hasPort && a.Port == src {
				require.Equal(t, 2, calls)
				require.Equal(t, 1, first.closes)
				require.Zero(t, second.closes)
				if tc.secondErr != nil {
					require.ErrorIs(t, err, tc.secondErr)
					require.Nil(t, got)
					return
				}
				require.NoError(t, err)
				require.Same(t, second, got)
				require.NoError(t, got.Close())
				require.Equal(t, 1, second.closes)
				return
			}
			require.NoError(t, err)
			require.Equal(t, 1, calls)
			require.Same(t, first, got)
			require.Zero(t, first.closes)
			require.NoError(t, got.Close())
			require.Equal(t, 1, first.closes)
		})
	}
}

func TestDirectPacketAllocationNative(t *testing.T) {
	ctx := context.Background()
	meta := &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: 443}
	t.Run("native dialer address", func(t *testing.T) {
		pc, err := dialer.NewDialer().ListenPacket(ctx, "udp", "", meta.AddrPort())
		require.NoError(t, err)
		defer pc.Close()
		addr, ok := pc.LocalAddr().(interface{ AddrPort() netip.AddrPort })
		require.True(t, ok)
		require.NotZero(t, addr.AddrPort().Port())
	})
	t.Run("public adapter address", func(t *testing.T) {
		pc, err := NewDirect().ListenPacketContext(ctx, meta)
		require.NoError(t, err)
		defer pc.Close()
		var local C.Metadata
		require.NoError(t, local.SetRemoteAddr(pc.LocalAddr()))
		require.NotZero(t, local.AddrPort().Port())
	})
}
