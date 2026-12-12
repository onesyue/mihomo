//go:build windows

package outbound

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func inspectSocketBufSizes(t *testing.T, raw syscall.RawConn) (rcv, snd int) {
	t.Helper()
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		rcv, sockErr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF)
		if sockErr != nil {
			return
		}
		snd, sockErr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF)
	}))
	require.NoError(t, sockErr)
	return rcv, snd
}
