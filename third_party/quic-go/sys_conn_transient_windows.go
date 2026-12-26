//go:build windows

package quic

// Windows doesn't use the POSIX pressure errno set above. Fail closed instead
// of swallowing an error whose semantics haven't been proven equivalent.
func isTransientReadError(error) bool { return false }

func isTransientWriteError(error) bool { return false }
