//go:build !windows && !plan9

package quic

import (
	"errors"
	"net"
	"os"
	"syscall"
)

// isTransientReadError returns true for transient kernel UDP socket errors that
// should be retried with backoff rather than treated as fatal Transport errors.
func isTransientReadError(err error) bool { return isTransientSocketErrno(err) }

// isTransientWriteError reports send-path kernel pressure that QUIC should
// recover from as packet loss instead of a connection-fatal socket error.
func isTransientWriteError(err error) bool { return isTransientSocketErrno(err) }

// isTransientSocketErrno recognizes the bare and wrapped forms produced by
// net.UDPConn. EIO and EINVAL are intentionally excluded: the GSO fallback in
// sconn.Write owns those errors and must still run.
func isTransientSocketErrno(err error) bool {
	if err == nil {
		return false
	}
	if syscallErr, ok := errors.AsType[*os.SyscallError](err); ok && transientErrno(syscallErr.Unwrap()) {
		return true
	}
	if opErr, ok := errors.AsType[*net.OpError](err); ok {
		if inner, ok := opErr.Err.(*os.SyscallError); ok && transientErrno(inner.Unwrap()) {
			return true
		}
	}
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ENOMEM)
}

func transientErrno(err error) bool {
	switch err {
	case syscall.EAGAIN, syscall.ENOBUFS, syscall.EINTR, syscall.ENOMEM:
		return true
	default:
		return false
	}
}
