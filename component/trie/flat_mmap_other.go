//go:build !unix && !windows

package trie

import (
	"io"
	"os"
	"unsafe"
)

// SupportsReadOnlyMmap reports whether this platform maps flat DomainSet files
// directly into read-only virtual memory pages without anonymous heap copies.
func SupportsReadOnlyMmap() bool {
	return false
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

	backing := make([]uint64, (int(size)+7)/8)
	data := unsafe.Slice((*byte)(unsafe.Pointer(&backing[0])), int(size))
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, nil, err
	}
	return data, nil, nil
}
