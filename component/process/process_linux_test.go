//go:build linux && !android

package process

import (
	"errors"
	"fmt"
	"net/netip"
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

func TestResolveSocketWithFallbackDualStackIPv4(t *testing.T) {
	v4 := netip.MustParseAddr("127.0.0.1")
	v4Mapped := netip.AddrFrom16(v4.As16())

	var seen []netip.Addr
	uid, inode, err := resolveSocketWithFallback("tcp", v4, 54321, func(network string, ip netip.Addr, port int) (uint32, uint32, error) {
		seen = append(seen, ip)
		if ip.Is4() {
			return 0, 0, ErrNotFound
		}
		require.True(t, ip.Is4In6())
		return 1000, 4242, nil
	})
	require.NoError(t, err)
	require.Equal(t, uint32(1000), uid)
	require.Equal(t, uint32(4242), inode)
	require.Equal(t, []netip.Addr{v4, v4Mapped}, seen)

	// Non-ErrNotFound errors must not trigger a dual-stack retry.
	calls := 0
	boom := errors.New("netlink unavailable")
	_, _, err = resolveSocketWithFallback("tcp", v4, 54321, func(string, netip.Addr, int) (uint32, uint32, error) {
		calls++
		return 0, 0, boom
	})
	require.ErrorIs(t, err, boom)
	require.Equal(t, 1, calls)

	// IPv6 lookups must not retry on ErrNotFound.
	calls = 0
	v6 := netip.MustParseAddr("::1")
	_, _, err = resolveSocketWithFallback("tcp", v6, 54321, func(string, netip.Addr, int) (uint32, uint32, error) {
		calls++
		return 0, 0, ErrNotFound
	})
	require.ErrorIs(t, err, ErrNotFound)
	require.Equal(t, 1, calls)
}
