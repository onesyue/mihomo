package vless

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPacketConnReadFromTruncatesOversizedPacketWithoutDesync(t *testing.T) {
	t.Parallel()

	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	remote := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	writer := &PacketConn{Conn: left, rAddr: remote}
	reader := &PacketConn{Conn: right, rAddr: remote}

	errCh := make(chan error, 2)
	go func() {
		if _, err := writer.WriteTo([]byte("0123456789ABCDEF"), remote); err != nil {
			errCh <- err
			return
		}
		_, err := writer.WriteTo([]byte("NEXT"), remote)
		errCh <- err
	}()

	smallBuf := make([]byte, 6)
	n, addr, err := reader.ReadFrom(smallBuf)
	require.NoError(t, err)
	require.Equal(t, 6, n)
	require.Equal(t, remote, addr)
	require.Equal(t, "012345", string(smallBuf[:n]))

	nextBuf := make([]byte, 16)
	n, addr, err = reader.ReadFrom(nextBuf)
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Equal(t, remote, addr)
	require.Equal(t, "NEXT", string(nextBuf[:n]))

	require.NoError(t, <-errCh)
}
