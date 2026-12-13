//go:build linux && !android

package process

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestProcSearchSkipsExitedProcess(t *testing.T) {
	// Until Wait reaps it, the child has a proc entry even after exit.
	child := exec.Command("/bin/true")
	require.NoError(t, child.Start())
	t.Cleanup(func() {
		if child.ProcessState == nil {
			_ = child.Wait()
		}
	})
	files, err := os.ReadDir("/proc")
	require.NoError(t, err)
	var exited, self os.DirEntry
	for _, entry := range files {
		switch entry.Name() {
		case strconv.Itoa(child.Process.Pid):
			exited = entry
		case strconv.Itoa(os.Getpid()):
			self = entry
		}
	}
	require.NotNil(t, exited)
	require.NotNil(t, self)
	require.NoError(t, child.Wait())
	_, err = exited.Info()
	require.ErrorIs(t, err, os.ErrNotExist)

	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	require.NoError(t, err)
	defer unix.Close(pair[1])
	socket := os.NewFile(uintptr(pair[0]), "test socket")
	defer socket.Close()
	info, err := socket.Stat()
	require.NoError(t, err)
	got, err := searchProcEntries([]os.DirEntry{exited, self}, uint32(info.Sys().(*syscall.Stat_t).Ino), uint32(os.Getuid()))
	require.NoError(t, err)
	want, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", os.Getpid()))
	require.NoError(t, err)
	require.Equal(t, want, got)
}
