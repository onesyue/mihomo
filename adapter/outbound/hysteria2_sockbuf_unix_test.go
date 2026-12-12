//go:build unix

package outbound

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func inspectSocketBufSizes(t *testing.T, raw syscall.RawConn) (rcv, snd int) {
	t.Helper()
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		rcv, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if sockErr != nil {
			return
		}
		snd, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
	}))
	require.NoError(t, sockErr)
	return rcv, snd
}
