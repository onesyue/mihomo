package trie

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/openacid/low/bitmap"
)

const (
	// FlatMrsMagic identifies YueLink's 8-byte-aligned read-only mmap DomainSet format.
	FlatMrsMagic = "YLMRSFL1"

	flatMrsFormatVersion uint32 = 1
	flatMrsEndianTag     uint32 = 0x04030201
	flatMrsSectionCount         = 5

	// Header layout (144 bytes, 8-byte aligned):
	//   [0..8)    magic ("YLMRSFL1")
	//   [8..12)   format version (uint32 LE = 1)
	//   [12..16)  native endian check tag (uint32 native = 0x04030201)
	//   [16..24)  source .mrs byte length (uint64 LE)
	//   [24..56)  source .mrs SHA-256 ([32]byte)
	//   [56..64)  rule count (uint64 LE)
	//   [64..144) 5 x (offset uint64 LE, byteLen uint64 LE) for:
	//             0: leaves ([]uint64)
	//             1: labelBitmap ([]uint64)
	//             2: labels ([]byte)
	//             3: ranks ([]int32)
	//             4: selects ([]int32)
	flatMrsHeaderSize = 64 + flatMrsSectionCount*16

	flatFileMaxSize   = 1 << 30 // 1 GiB sanity ceiling
	flatFileTmpSuffix = ".tmp"
	flatFileTmpMaxAge = time.Hour
)

var (
	ErrInvalidFlatDomainSet = errors.New("invalid flat domain set")
	ErrUnsupportedFlatArch  = errors.New("flat domain set requires little-endian architecture")
)

type flatMapping struct {
	unmap  func() error
	closed atomic.Bool
}

func (m *flatMapping) Close() error {
	if m == nil || !m.closed.CompareAndSwap(false, true) {
		return nil
	}
	if m.unmap != nil {
		return m.unmap()
	}
	return nil
}

// flatMappingOwner is a dedicated non-zero-sized heap handle stored in
// DomainSet.backing. When the DomainSet and all slices derived from it become
// unreachable, runtime.AddCleanup releases the underlying OS memory mapping.
type flatMappingOwner struct {
	_ byte
}

func releaseFlatMapping(m *flatMapping) {
	_ = m.Close()
}

func isNativeLittleEndian() bool {
	var v uint16 = 1
	return *(*byte)(unsafe.Pointer(&v)) == 1
}

func alignUp8(n uint64) (uint64, bool) {
	if n > math.MaxUint64-7 {
		return 0, false
	}
	return (n + 7) &^ 7, true
}

func sliceAsBytes[T uint64 | int32](s []T) []byte {
	if len(s) == 0 {
		return nil
	}
	elemSize := int(unsafe.Sizeof(s[0]))
	return unsafe.Slice((*byte)(unsafe.Pointer(&s[0])), len(s)*elemSize)
}

func bytesAsSlice[T uint64 | int32](b []byte) []T {
	if len(b) == 0 {
		return nil
	}
	var zero T
	elemSize := int(unsafe.Sizeof(zero))
	return unsafe.Slice((*T)(unsafe.Pointer(&b[0])), len(b)/elemSize)
}

// MarshalDomainSetFlat serializes ss into an 8-byte-aligned YLMRSFL1 flat image
// bound to the exact source .mrs SHA-256, byte length, and rule count.
func MarshalDomainSetFlat(ss *DomainSet, sourceMrsSHA256 [32]byte, sourceMrsLen uint64, ruleCount int) ([]byte, error) {
	if !isNativeLittleEndian() {
		return nil, ErrUnsupportedFlatArch
	}
	if ruleCount < 0 {
		return nil, ErrInvalidFlatDomainSet
	}

	var sections [flatMrsSectionCount][]byte
	if ss != nil && len(ss.labelBitmap) > 0 {
		words := len(ss.labelBitmap)
		if len(ss.ranks) != words+1 {
			return nil, ErrInvalidFlatDomainSet
		}
		nodes := int(ss.ranks[words])
		wantLeaves := (nodes + 63) >> 6
		leaves := ss.leaves
		if len(leaves) < wantLeaves {
			padded := make([]uint64, wantLeaves)
			copy(padded, leaves)
			leaves = padded
		} else if len(leaves) > wantLeaves {
			leaves = leaves[:wantLeaves]
		}
		sections = [flatMrsSectionCount][]byte{
			sliceAsBytes(leaves),
			sliceAsBytes(ss.labelBitmap),
			ss.labels,
			sliceAsBytes(ss.ranks),
			sliceAsBytes(ss.selects),
		}
	}

	var offsets [flatMrsSectionCount]uint64
	var lengths [flatMrsSectionCount]uint64
	cursor := uint64(flatMrsHeaderSize)
	for i, sec := range sections {
		offsets[i] = cursor
		lengths[i] = uint64(len(sec))
		padded, ok := alignUp8(lengths[i])
		if !ok || cursor > flatFileMaxSize-padded {
			return nil, ErrInvalidFlatDomainSet
		}
		cursor += padded
	}

	out := make([]byte, int(cursor))
	copy(out[0:8], FlatMrsMagic)
	binary.LittleEndian.PutUint32(out[8:12], flatMrsFormatVersion)
	binary.NativeEndian.PutUint32(out[12:16], flatMrsEndianTag)
	binary.LittleEndian.PutUint64(out[16:24], sourceMrsLen)
	copy(out[24:56], sourceMrsSHA256[:])
	binary.LittleEndian.PutUint64(out[56:64], uint64(ruleCount))

	descOff := 64
	for i := range flatMrsSectionCount {
		binary.LittleEndian.PutUint64(out[descOff:descOff+8], offsets[i])
		binary.LittleEndian.PutUint64(out[descOff+8:descOff+16], lengths[i])
		descOff += 16
		if lengths[i] > 0 {
			copy(out[offsets[i]:offsets[i]+lengths[i]], sections[i])
		}
	}

	runtime.KeepAlive(ss)
	return out, nil
}

// UnmarshalDomainSetFlat validates the YLMRSFL1 header, source .mrs identity,
// 8-byte alignment, section bounds, and succinct-trie invariants, returning a
// zero-copy DomainSet backed directly by data.
func UnmarshalDomainSetFlat(data []byte, expectedMrsSHA256 [32]byte, expectedMrsLen uint64, backing any) (*DomainSet, int, error) {
	if !isNativeLittleEndian() {
		return nil, 0, ErrUnsupportedFlatArch
	}
	if len(data) < flatMrsHeaderSize || uint64(len(data)) > flatFileMaxSize {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	if uintptr(unsafe.Pointer(&data[0]))&7 != 0 {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	if string(data[0:8]) != FlatMrsMagic {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	if binary.LittleEndian.Uint32(data[8:12]) != flatMrsFormatVersion {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	if binary.NativeEndian.Uint32(data[12:16]) != flatMrsEndianTag ||
		binary.LittleEndian.Uint32(data[12:16]) != flatMrsEndianTag {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	if binary.LittleEndian.Uint64(data[16:24]) != expectedMrsLen {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	if !bytes.Equal(data[24:56], expectedMrsSHA256[:]) {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	rawCount := binary.LittleEndian.Uint64(data[56:64])
	if rawCount > uint64(math.MaxInt) {
		return nil, 0, ErrInvalidFlatDomainSet
	}

	total := uint64(len(data))
	cursor := uint64(flatMrsHeaderSize)
	var sections [flatMrsSectionCount][]byte
	descOff := 64
	for i := range flatMrsSectionCount {
		off := binary.LittleEndian.Uint64(data[descOff : descOff+8])
		size := binary.LittleEndian.Uint64(data[descOff+8 : descOff+16])
		descOff += 16

		if off != cursor || off&7 != 0 {
			return nil, 0, ErrInvalidFlatDomainSet
		}
		switch i {
		case 0, 1: // []uint64
			if size&7 != 0 {
				return nil, 0, ErrInvalidFlatDomainSet
			}
		case 3, 4: // []int32
			if size&3 != 0 {
				return nil, 0, ErrInvalidFlatDomainSet
			}
		}
		if size > total-off {
			return nil, 0, ErrInvalidFlatDomainSet
		}
		padded, ok := alignUp8(size)
		if !ok || padded > total-off {
			return nil, 0, ErrInvalidFlatDomainSet
		}
		sections[i] = data[off : off+size : off+size]
		cursor = off + padded
	}
	if cursor != total {
		return nil, 0, ErrInvalidFlatDomainSet
	}

	if len(sections[1]) == 0 {
		for i := range flatMrsSectionCount {
			if len(sections[i]) != 0 {
				return nil, 0, ErrInvalidFlatDomainSet
			}
		}
		return nil, int(rawCount), nil
	}

	ss := &DomainSet{
		leaves:      bytesAsSlice[uint64](sections[0]),
		labelBitmap: bytesAsSlice[uint64](sections[1]),
		labels:      sections[2],
		ranks:       bytesAsSlice[int32](sections[3]),
		selects:     bytesAsSlice[int32](sections[4]),
		backing:     backing,
	}

	words := len(ss.labelBitmap)
	if len(ss.ranks) != words+1 {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	var onesAcc int32
	for w := range words {
		if ss.ranks[w] != onesAcc {
			return nil, 0, ErrInvalidFlatDomainSet
		}
		pop := bits.OnesCount64(ss.labelBitmap[w])
		if int64(onesAcc)+int64(pop) > math.MaxInt32 {
			return nil, 0, ErrInvalidFlatDomainSet
		}
		onesAcc += int32(pop)
	}
	if ss.ranks[words] != onesAcc {
		return nil, 0, ErrInvalidFlatDomainSet
	}

	last := ss.labelBitmap[words-1]
	nodes := int(onesAcc)
	if nodes <= 0 || last == 0 {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	if len(ss.labels) != nodes-1 {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	if nodes+len(ss.labels) != (words<<6)-bits.LeadingZeros64(last) {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	if len(ss.selects) != (nodes+31)>>5 || len(ss.leaves) != (nodes+63)>>6 {
		return nil, 0, ErrInvalidFlatDomainSet
	}
	for s, sel := range ss.selects {
		if sel < 0 || int(sel>>6) >= words {
			return nil, 0, ErrInvalidFlatDomainSet
		}
		r, bit := bitmap.Rank64(ss.labelBitmap, ss.ranks, sel)
		if bit == 0 || r != int32(s<<5) {
			return nil, 0, ErrInvalidFlatDomainSet
		}
	}

	runtime.KeepAlive(backing)
	return ss, int(rawCount), nil
}

// OpenFlatDomainSetFile memory-maps path read-only, verifies its YLMRSFL1
// header against expectedMrsSHA256 and expectedMrsLen, and binds mapping
// cleanup to the returned DomainSet's GC reachability.
func OpenFlatDomainSetFile(path string, expectedMrsSHA256 [32]byte, expectedMrsLen uint64) (*DomainSet, int, error) {
	if !isNativeLittleEndian() {
		return nil, 0, ErrUnsupportedFlatArch
	}
	data, mapping, err := mapFlatFile(path, flatMrsHeaderSize)
	if err != nil {
		return nil, 0, err
	}
	var owner any
	if mapping != nil {
		handle := new(flatMappingOwner)
		runtime.AddCleanup(handle, releaseFlatMapping, mapping)
		owner = handle
	}
	ss, count, err := UnmarshalDomainSetFlat(data, expectedMrsSHA256, expectedMrsLen, owner)
	if err != nil {
		if mapping != nil {
			_ = mapping.Close()
		}
		return nil, 0, err
	}
	if ss == nil && mapping != nil {
		// Empty set holds no slices into data; release mapping immediately.
		_ = mapping.Close()
	}
	if ss != nil && mapping != nil {
		ss.mapping = mapping
	}
	return ss, count, nil
}

// WriteFlatFileAtomic writes buf to a temporary file in filepath.Dir(path),
// fsyncs it, and atomically renames it onto path.
func WriteFlatFileAtomic(path string, buf []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*"+flatFileTmpSuffix)
	if err != nil {
		return err
	}
	tmp := file.Name()
	_, err = file.Write(buf)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// PruneFlatTempFile removes stale *.tmp files left behind by interrupted writes.
func PruneFlatTempFile(dir string, entry os.DirEntry) bool {
	if !strings.HasSuffix(entry.Name(), flatFileTmpSuffix) {
		return false
	}
	if info, err := entry.Info(); err == nil && time.Since(info.ModTime()) > flatFileTmpMaxAge {
		_ = os.Remove(filepath.Join(dir, entry.Name()))
	}
	return true
}
