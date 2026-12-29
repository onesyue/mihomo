package net

import (
	"bytes"
	"io"
	"testing"

	"github.com/metacubex/mihomo/common/buf"
	"github.com/metacubex/sing/common/network"
	"github.com/stretchr/testify/require"
)

func TestBufferedConnImmediatePostSniffReaderRelease(t *testing.T) {
	t.Run("Read drains sniffed bytes and drops 4KiB bufio.Reader immediately", func(t *testing.T) {
		payload := []byte("TLS-ClientHello-sniff-prefix-followed-by-stream-body")
		bc := NewBufferedConn(&testReaderConn{Reader: bytes.NewReader(payload)})
		require.NotNil(t, bc.r)

		peeked, err := bc.Peek(16)
		require.NoError(t, err)
		require.Equal(t, payload[:16], peeked)
		require.Greater(t, bc.Buffered(), 0)

		out := make([]byte, len(payload))
		n, err := bc.Read(out)
		require.NoError(t, err)
		require.Equal(t, payload, out[:n])
		require.Nil(t, bc.r, "bufio.Reader must be released immediately once buffered bytes drain")
		require.Zero(t, bc.Buffered())
	})

	t.Run("Read on un-peeked BufferedConn drops bufio.Reader without buffering", func(t *testing.T) {
		payload := []byte("un-sniffed-direct-stream")
		bc := NewBufferedConn(&testReaderConn{Reader: bytes.NewReader(payload)})
		require.NotNil(t, bc.r)

		out := make([]byte, 10)
		n, err := bc.Read(out)
		require.NoError(t, err)
		require.Equal(t, payload[:10], out[:n])
		require.Nil(t, bc.r, "un-sniffed Read must drop empty bufio.Reader immediately")

		rest, err := io.ReadAll(bc)
		require.NoError(t, err)
		require.Equal(t, payload[10:], rest)
	})

	t.Run("ReadCached copies into right-sized pooled Buffer and drops bufio.Reader", func(t *testing.T) {
		payload := bytes.Repeat([]byte("abcd"), 100) // 400 B < 4 KiB
		bc := NewBufferedConn(&testReaderConn{Reader: bytes.NewReader(payload)})
		_, err := bc.Peek(64)
		require.NoError(t, err)
		bufferedLen := bc.Buffered()
		require.Equal(t, len(payload), bufferedLen)

		cached := bc.ReadCached()
		require.NotNil(t, cached)
		require.Nil(t, bc.r, "ReadCached must drop c.r on the very first call so 4KiB array is never pinned")
		require.Equal(t, payload, cached.Bytes())
		// Release returns pooled slab buffer cleanly without panic or double-free.
		cached.Release()
		require.Nil(t, bc.ReadCached())
	})
}

type chunkRecordingReader struct {
	chunks    [][]byte
	idx       int
	readSizes []int
}

func (r *chunkRecordingReader) Read(p []byte) (int, error) {
	r.readSizes = append(r.readSizes, len(p))
	if r.idx >= len(r.chunks) {
		return 0, io.EOF
	}
	chunk := r.chunks[r.idx]
	r.idx++
	n := copy(p, chunk)
	if n < len(chunk) {
		// Re-queue unread tail so partial reads preserve stream bytes.
		r.chunks[r.idx-1] = chunk[n:]
		r.idx--
	}
	return n, nil
}

type mockReadWaiterReader struct {
	payload    []byte
	waitCalled bool
	done       bool
}

func (m *mockReadWaiterReader) Read([]byte) (int, error) {
	panic("unexpected plain Read when N.ReadWaiter fast path is available")
}

func (m *mockReadWaiterReader) InitializeReadWaiter(network.ReadWaitOptions) bool {
	return false
}

func (m *mockReadWaiterReader) WaitReadBuffer() (*buf.Buffer, error) {
	m.waitCalled = true
	if m.done {
		return nil, io.EOF
	}
	m.done = true
	b := buf.NewSize(len(m.payload))
	_, _ = b.Write(m.payload)
	return b, nil
}

func TestAdaptiveRelayCopyPromotionDemotionBudgetAndReadWaiterFastPath(t *testing.T) {
	t.Run("OS tier profiles", func(t *testing.T) {
		smallIOS, burstIOS, maxIOS := relayBurstProfileForOS("ios", false)
		require.Equal(t, 2*1024, smallIOS)
		require.Equal(t, 16*1024, burstIOS)
		require.Greater(t, maxIOS, int64(0))

		smallDesktop, burstDesktop, maxDesktop := relayBurstProfileForOS("darwin", false)
		require.Equal(t, 4*1024, smallDesktop)
		require.Equal(t, 32*1024, burstDesktop)
		require.Greater(t, maxDesktop, int64(0))
	})

	t.Run("promotes on full smallBuf read and immediately demotes on short read", func(t *testing.T) {
		const small = 2048
		const burst = 16384
		c1 := bytes.Repeat([]byte("A"), 200)   // idle/IM keep-alive (< 2048) -> stay small
		c2 := bytes.Repeat([]byte("B"), small) // fills smallBuf (== 2048) -> promote to burst (16384)
		c3 := bytes.Repeat([]byte("C"), 12000) // burst read (>= 2048) -> stay burst (16384)
		c4 := bytes.Repeat([]byte("D"), 512)   // short tail (< 2048) -> immediately demote back to small (2048)
		c5 := bytes.Repeat([]byte("E"), 100)   // post-demotion idle frame -> read with small (2048)!

		src := &chunkRecordingReader{chunks: [][]byte{c1, c2, c3, c4, c5}}
		var dst bytes.Buffer
		copied, err := RelayCopyWithProfile(&dst, src, small, burst, 8)
		require.NoError(t, err)
		want := bytes.Join([][]byte{c1, c2, c3, c4, c5}, nil)
		require.Equal(t, int64(len(want)), copied)
		require.Equal(t, want, dst.Bytes())
		// Expected buffer sizes offered to Read:
		// c1: 2048, c2: 2048 (promotes!), c3: 16384, c4: 16384 (demotes!), c5: 2048, EOF: 2048
		require.Equal(t, []int{small, small, burst, burst, small, small}, src.readSizes)
		require.Zero(t, relayBurstsHeld.Load(), "burst budget counter must return to 0")
	})

	t.Run("respects atomic burst budget ceiling", func(t *testing.T) {
		const small = 2048
		const burst = 16384
		src := &chunkRecordingReader{chunks: [][]byte{
			bytes.Repeat([]byte("X"), small),
			bytes.Repeat([]byte("Y"), small),
		}}
		var dst bytes.Buffer
		// maxBursts = 0 forces all reads to remain in small tier cleanly.
		copied, err := RelayCopyWithProfile(&dst, src, small, burst, 0)
		require.NoError(t, err)
		require.Equal(t, int64(2*small), copied)
		require.Equal(t, []int{small, small, small}, src.readSizes)
	})

	t.Run("preserves N.ReadWaiter zero-copy fast path untouched", func(t *testing.T) {
		waiterSrc := &mockReadWaiterReader{payload: []byte("zero-copy-read-waiter-payload")}
		var dst bytes.Buffer
		copied, err := RelayCopy(&dst, waiterSrc)
		require.NoError(t, err)
		require.True(t, waiterSrc.waitCalled)
		require.Equal(t, int64(len(waiterSrc.payload)), copied)
		require.Equal(t, waiterSrc.payload, dst.Bytes())
	})
}
