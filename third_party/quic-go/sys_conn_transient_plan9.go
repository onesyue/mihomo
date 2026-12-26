//go:build plan9

package quic

// Plan 9 has no POSIX errno set: syscall.EAGAIN, ENOBUFS, EINTR and ENOMEM do
// not exist there. Fail closed for the same reason the Windows variant does.
func isTransientReadError(error) bool { return false }

func isTransientWriteError(error) bool { return false }
