//go:build unix

package trie

import (
	"os"
	"syscall"
)

// SupportsReadOnlyMmap reports whether this platform maps flat DomainSet files
// directly into read-only virtual memory pages without anonymous heap copies.
func SupportsReadOnlyMmap() bool {
	return isNativeLittleEndian()
}

func mapFlatFile(path string, minSize int64) ([]byte, *flatMapping, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, ErrInvalidFlatDomainSet
	}
	size := info.Size()
	if size < minSize || size > flatFileMaxSize || size > int64(^uint(0)>>1) {
		return nil, nil, ErrInvalidFlatDomainSet
	}

	data, err := syscall.Mmap(int(file.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, nil, err
	}
	mapping := &flatMapping{
		unmap: func() error {
			return syscall.Munmap(data)
		},
	}
	return data, mapping, nil
}
