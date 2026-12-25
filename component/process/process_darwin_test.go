//go:build darwin

package process

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseProcArgsExecPath(t *testing.T) {
	t.Parallel()

	var argc [4]byte
	binary.LittleEndian.PutUint32(argc[:], 2)

	valid := append([]byte{}, argc[:]...)
	valid = append(valid, "/Applications/YueLink.app/Contents/MacOS/YueLink\x00\x00arg0\x00--flag\x00"...)
	got, err := parseProcArgsExecPath(valid)
	require.NoError(t, err)
	require.Equal(t, "/Applications/YueLink.app/Contents/MacOS/YueLink", got)

	unterminated := append([]byte{}, argc[:]...)
	unterminated = append(unterminated, "/usr/local/bin/mihomo"...)
	got, err = parseProcArgsExecPath(unterminated)
	require.NoError(t, err)
	require.Equal(t, "/usr/local/bin/mihomo", got)

	for _, bad := range [][]byte{
		nil,
		{1, 2, 3},
		argc[:],
		append(append([]byte{}, argc[:]...), 0, 'a'),
	} {
		_, err := parseProcArgsExecPath(bad)
		require.ErrorIs(t, err, ErrNotFound)
	}
}

func TestGetExecPathFromProcArgsCurrentProcess(t *testing.T) {
	pid := uint32(os.Getpid())
	exe, err := os.Executable()
	require.NoError(t, err)

	procArgsPath, err := getExecPathFromProcArgs(pid)
	require.NoError(t, err)
	require.NotEmpty(t, procArgsPath)
	require.Equal(t, filepath.Base(exe), filepath.Base(procArgsPath))

	fullPath, err := getExecPathFromPID(pid)
	require.NoError(t, err)
	require.NotEmpty(t, fullPath)
	require.Equal(t, filepath.Base(exe), filepath.Base(fullPath))
}
