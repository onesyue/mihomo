package statistic

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

type chainStubTCPConn struct {
	N.ExtendedConn
	chain C.Chain
}

func (c chainStubTCPConn) Chains() C.Chain               { return c.chain }
func (c chainStubTCPConn) ProviderChains() C.Chain       { return nil }
func (c chainStubTCPConn) AppendToChains(C.ProxyAdapter) {}
func (c chainStubTCPConn) RemoteDestination() string     { return "198.51.100.10" }

type chainStubUDPConn struct {
	chain    C.Chain
	readData []byte
	readAddr net.Addr
}

func (c *chainStubUDPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n := copy(b, c.readData)
	return n, c.readAddr, nil
}

func (c *chainStubUDPConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	return c.readData, func() {}, c.readAddr, nil
}

func (c *chainStubUDPConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return len(b), nil
}

func (c *chainStubUDPConn) Close() error                     { return nil }
func (c *chainStubUDPConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4zero, Port: 0} }
func (c *chainStubUDPConn) SetDeadline(time.Time) error      { return nil }
func (c *chainStubUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (c *chainStubUDPConn) SetWriteDeadline(time.Time) error { return nil }
func (c *chainStubUDPConn) Chains() C.Chain                  { return c.chain }
func (c *chainStubUDPConn) ProviderChains() C.Chain          { return nil }
func (c *chainStubUDPConn) AppendToChains(C.ProxyAdapter)    {}
func (c *chainStubUDPConn) RemoteDestination() string        { return "198.51.100.20" }
func (c *chainStubUDPConn) ResolveUDP(context.Context, *C.Metadata) error {
	return nil
}

func TestIsProxiedChainClassification(t *testing.T) {
	nonProxied := []C.Chain{
		nil,
		{},
		{""},
		{"   "},
		{"DIRECT"},
		{"direct"},
		{C.Direct.String()},
		{"DIRECT", "🚀 节点选择"},
		{"COMPATIBLE"},
		{"COMPATIBLE", "GLOBAL"},
		{"REJECT"},
		{"reject", "AdBlock"},
		{C.Reject.String()},
		{"REJECT-DROP"},
		{"reject-drop", "QUIC-Block"},
		{C.RejectDrop.String()},
		{"PASS"},
		{C.Pass.String()},
		{"PASS-RULE"},
		{C.PassRule.String()},
	}
	for _, ch := range nonProxied {
		require.False(t, isProxiedChain(ch), "chain %v must NOT be classified as proxied", ch)
	}

	proxied := []C.Chain{
		{"悦 · 🇭🇰 香港 01"},
		{"悦 · 🇭🇰 香港 01", "悦 · ⚡ 自动选择", "🚀 节点选择"},
		{"悦 · 🇺🇸 美国 AI 01", "悦 · 🇺🇸 美国聚合", "AI"},
		{"hy2-sg-01", "GLOBAL"},
	}
	for _, ch := range proxied {
		require.True(t, isProxiedChain(ch), "chain %v MUST be classified as proxied", ch)
	}
}

func TestTCPTrackerSeparatesProxiedFromDirectAndRejectTraffic(t *testing.T) {
	cases := []struct {
		name        string
		chain       C.Chain
		pushManager bool
		wantTotal   bool
		wantProxy   bool
	}{
		{
			name:        "direct-leaf",
			chain:       C.Chain{"DIRECT"},
			pushManager: true,
			wantTotal:   true,
			wantProxy:   false,
		},
		{
			name:        "direct-via-selector-group",
			chain:       C.Chain{"DIRECT", "🚀 节点选择"},
			pushManager: true,
			wantTotal:   true,
			wantProxy:   false,
		},
		{
			name:        "reject",
			chain:       C.Chain{"REJECT"},
			pushManager: true,
			wantTotal:   true,
			wantProxy:   false,
		},
		{
			name:        "reject-drop",
			chain:       C.Chain{"REJECT-DROP", "QUIC-Policy"},
			pushManager: true,
			wantTotal:   true,
			wantProxy:   false,
		},
		{
			name:        "pass",
			chain:       C.Chain{"PASS"},
			pushManager: true,
			wantTotal:   true,
			wantProxy:   false,
		},
		{
			name:        "multi-hop-proxy-chain",
			chain:       C.Chain{"悦 · 🇭🇰 香港 01", "悦 · ⚡ 自动选择", "🚀 节点选择"},
			pushManager: true,
			wantTotal:   true,
			wantProxy:   true,
		},
		{
			name:        "proxy-chain-with-push-disabled",
			chain:       C.Chain{"悦 · 🇭🇰 香港 01", "悦 · ⚡ 自动选择", "🚀 节点选择"},
			pushManager: false,
			wantTotal:   false,
			wantProxy:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := newManager(time.Hour)
			defer mgr.stop()

			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()

			// Include initial peeked upload/download bytes plus Read/Write, ReadBuffer/WriteBuffer, and Unwrap CountFuncs.
			const (
				initUp   = int64(64)
				initDown = int64(32)
				write1   = int64(100)
				read1    = int64(200)
				writeBuf = int64(150)
				readBuf  = int64(250)
				unwrapUp = int64(300)
				unwrapDn = int64(400)
			)

			tr := NewTCPTracker(
				chainStubTCPConn{ExtendedConn: N.NewExtendedConn(left), chain: tc.chain},
				mgr,
				&C.Metadata{},
				nil,
				initUp,
				initDown,
				tc.pushManager,
			)
			defer tr.Close()

			// 1) Standard Write / Read
			var ioWG sync.WaitGroup
			ioWG.Add(1)
			go func() {
				defer ioWG.Done()
				sink := make([]byte, write1)
				_, _ = right.Read(sink)
				_, _ = right.Write(make([]byte, read1))

				sinkBuf := make([]byte, writeBuf)
				_, _ = right.Read(sinkBuf)
				_, _ = right.Write(make([]byte, readBuf))
			}()

			_, err := tr.Write(make([]byte, write1))
			require.NoError(t, err)

			rBuf := make([]byte, read1)
			n, err := tr.Read(rBuf)
			require.NoError(t, err)
			require.EqualValues(t, read1, n)

			// 2) WriteBuffer / ReadBuffer
			wb := buf.NewPacket()
			_, _ = wb.Write(make([]byte, writeBuf))
			require.NoError(t, tr.WriteBuffer(wb))
			wb.Release()

			rb := buf.NewSize(int(readBuf))
			require.NoError(t, tr.ReadBuffer(rb))
			rb.Release()

			ioWG.Wait()

			// 3) UnwrapWriter / UnwrapReader CountFuncs (splice / zero-copy path)
			_, wCounts := tr.UnwrapWriter()
			for _, fn := range wCounts {
				fn(unwrapUp)
			}
			_, rCounts := tr.UnwrapReader()
			for _, fn := range rCounts {
				fn(unwrapDn)
			}

			expectedUp := initUp + write1 + writeBuf + unwrapUp
			expectedDown := initDown + read1 + readBuf + unwrapDn

			require.Equal(t, expectedUp, tr.UploadTotal.Load())
			require.Equal(t, expectedDown, tr.DownloadTotal.Load())

			totUp, totDown := mgr.Total()
			proxyUp, proxyDown := mgr.ProxyTotal()
			if tc.wantTotal {
				require.Equal(t, expectedUp, totUp)
				require.Equal(t, expectedDown, totDown)
			} else {
				require.Zero(t, totUp)
				require.Zero(t, totDown)
			}

			if tc.wantProxy {
				require.Equal(t, expectedUp, proxyUp)
				require.Equal(t, expectedDown, proxyDown)
			} else {
				require.Zero(t, proxyUp)
				require.Zero(t, proxyDown)
			}

			mgr.ResetStatistic()
			totUpAfter, totDownAfter := mgr.Total()
			proxyUpAfter, proxyDownAfter := mgr.ProxyTotal()
			require.Zero(t, totUpAfter)
			require.Zero(t, totDownAfter)
			require.Zero(t, proxyUpAfter)
			require.Zero(t, proxyDownAfter)
		})
	}
}

func TestUDPTrackerSeparatesProxiedFromDirectAndRejectTraffic(t *testing.T) {
	dstAddr := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}
	cases := []struct {
		name      string
		chain     C.Chain
		wantProxy bool
	}{
		{name: "direct", chain: C.Chain{"DIRECT"}, wantProxy: false},
		{name: "reject", chain: C.Chain{"REJECT"}, wantProxy: false},
		{name: "reject-drop", chain: C.Chain{"REJECT-DROP"}, wantProxy: false},
		{name: "pass", chain: C.Chain{"PASS"}, wantProxy: false},
		{name: "multi-hop-proxy", chain: C.Chain{"悦 · 🇭🇰 香港 01", "悦 · ⚡ 自动选择", "🚀 节点选择"}, wantProxy: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := newManager(time.Hour)
			defer mgr.stop()

			raw := &chainStubUDPConn{
				chain:    tc.chain,
				readData: make([]byte, 512),
				readAddr: dstAddr,
			}
			ut := NewUDPTracker(raw, mgr, &C.Metadata{}, nil, 16, 32, true)
			defer ut.Close()

			_, err := ut.WriteTo(make([]byte, 128), dstAddr)
			require.NoError(t, err)

			bufSlice := make([]byte, 1024)
			n, _, err := ut.ReadFrom(bufSlice)
			require.NoError(t, err)
			require.Equal(t, 512, n)

			data, put, _, err := ut.WaitReadFrom()
			require.NoError(t, err)
			require.Len(t, data, 512)
			if put != nil {
				put()
			}

			const wantUp = int64(16 + 128)
			const wantDown = int64(32 + 512 + 512)

			totUp, totDown := mgr.Total()
			require.Equal(t, wantUp, totUp)
			require.Equal(t, wantDown, totDown)

			proxyUp, proxyDown := mgr.ProxyTotal()
			if tc.wantProxy {
				require.Equal(t, wantUp, proxyUp)
				require.Equal(t, wantDown, proxyDown)
			} else {
				require.Zero(t, proxyUp)
				require.Zero(t, proxyDown)
			}

			mgr.ResetStatistic()
			pUp, pDown := mgr.ProxyTotal()
			require.Zero(t, pUp)
			require.Zero(t, pDown)
		})
	}
}

func TestManagerConcurrentDirectVsProxyTrafficIsolationRace(t *testing.T) {
	mgr := newManager(5 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.handle()
	}()
	defer func() {
		mgr.stop()
		<-done
	}()

	dstAddr := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	directUDP := NewUDPTracker(
		&chainStubUDPConn{chain: C.Chain{"DIRECT"}, readData: make([]byte, 1024), readAddr: dstAddr},
		mgr,
		&C.Metadata{},
		nil,
		0,
		0,
		true,
	)
	defer directUDP.Close()

	proxyUDP := NewUDPTracker(
		&chainStubUDPConn{chain: C.Chain{"悦 · 🇭🇰 香港 01", "悦 · ⚡ 自动选择", "🚀 节点选择"}, readData: make([]byte, 512), readAddr: dstAddr},
		mgr,
		&C.Metadata{},
		nil,
		0,
		0,
		true,
	)
	defer proxyUDP.Close()

	const workers = 8
	const iters = 100
	var wg sync.WaitGroup
	for range workers {
		wg.Add(2)
		go func() {
			defer wg.Done()
			readBuf := make([]byte, 2048)
			writePayload := make([]byte, 256)
			for range iters {
				_, _ = directUDP.WriteTo(writePayload, dstAddr)
				_, _, _ = directUDP.ReadFrom(readBuf)
				_, _ = mgr.Total()
				_, _ = mgr.ProxyTotal()
			}
		}()
		go func() {
			defer wg.Done()
			readBuf := make([]byte, 2048)
			writePayload := make([]byte, 128)
			for range iters {
				_, _ = proxyUDP.WriteTo(writePayload, dstAddr)
				_, _, _ = proxyUDP.ReadFrom(readBuf)
				_, _ = mgr.Total()
				_, _ = mgr.ProxyTotal()
			}
		}()
	}
	wg.Wait()

	wantProxyUp := int64(workers * iters * 128)
	wantProxyDown := int64(workers * iters * 512)
	wantDirectUp := int64(workers * iters * 256)
	wantDirectDown := int64(workers * iters * 1024)

	totUp, totDown := mgr.Total()
	proxyUp, proxyDown := mgr.ProxyTotal()
	require.Equal(t, wantDirectUp+wantProxyUp, totUp)
	require.Equal(t, wantDirectDown+wantProxyDown, totDown)
	require.Equal(t, wantProxyUp, proxyUp)
	require.Equal(t, wantProxyDown, proxyDown)

	mgr.ResetStatistic()
	totUp, totDown = mgr.Total()
	proxyUp, proxyDown = mgr.ProxyTotal()
	require.Zero(t, totUp)
	require.Zero(t, totDown)
	require.Zero(t, proxyUp)
	require.Zero(t, proxyDown)
}
