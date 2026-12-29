//go:build windows

package trie

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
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

	sizeHi := uint32(uint64(size) >> 32)
	sizeLo := uint32(uint64(size))
	hMap, err := windows.CreateFileMapping(windows.Handle(file.Fd()), nil, windows.PAGE_READONLY, sizeHi, sizeLo, nil)
	if err != nil {
		return nil, nil, err
	}

	addr, err := windows.MapViewOfFile(hMap, windows.FILE_MAP_READ, 0, 0, uintptr(size))
	if err != nil {
		_ = windows.CloseHandle(hMap)
		return nil, nil, err
	}

	// Copy the OS view base address through unsafe.Pointer(&addr) so go vet's
	// unsafeptr check recognizes a non-Go OS virtual address conversion.
	base := *(*unsafe.Pointer)(unsafe.Pointer(&addr))
	data := unsafe.Slice((*byte)(base), int(size))
	mapping := &flatMapping{
		unmap: func() error {
			unmapErr := windows.UnmapViewOfFile(addr)
			closeErr := windows.CloseHandle(hMap)
			if unmapErr != nil {
				return unmapErr
			}
			return closeErr
		},
	}
	return data, mapping, nil
}
