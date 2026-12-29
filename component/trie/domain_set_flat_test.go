package trie_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/component/trie"
	"github.com/stretchr/testify/require"
)

func TestDomainSetFlatMmapRoundTripAlignmentAndSafety(t *testing.T) {
	domains := []string{
		"claude.ai",
		"+.anthropic.com",
		".openai.com",
		"*.cdn.cloudflare.net",
		"api.*.github.com",
		"中文.测试.cn",
		"+.example.org",
	}

	var builder trie.DomainSetBuilder
	for _, d := range domains {
		require.NoError(t, builder.Insert(d))
	}
	orig := builder.Build()
	require.NotNil(t, orig)
	require.False(t, orig.IsMapped())

	fakeMrsPayload := []byte("synthetic-mrs-source-bytes-for-sha256-identity")
	sum := sha256.Sum256(fakeMrsPayload)
	srcLen := uint64(len(fakeMrsPayload))

	flatBytes, err := trie.MarshalDomainSetFlat(orig, sum, srcLen, len(domains))
	require.NoError(t, err)
	require.Equal(t, trie.FlatMrsMagic, string(flatBytes[:8]))
	require.Zero(t, len(flatBytes)&7, "flat image total byte length must be 8-byte aligned")

	// Every section offset in the 144-byte header must be 8-byte aligned.
	for sec := range 5 {
		off := binary.LittleEndian.Uint64(flatBytes[64+sec*16 : 72+sec*16])
		require.Zero(t, off&7, "section %d offset %d must be 8-byte aligned", sec, off)
	}

	flatPath := filepath.Join(t.TempDir(), "domains.flat")
	require.NoError(t, trie.WriteFlatFileAtomic(flatPath, flatBytes))

	mapped, count, err := trie.OpenFlatDomainSetFile(flatPath, sum, srcLen)
	require.NoError(t, err)
	require.Equal(t, len(domains), count)
	require.NotNil(t, mapped)
	if trie.SupportsReadOnlyMmap() {
		require.True(t, mapped.IsMapped(), "DomainSet should be backed by read-only mmap")
	}

	queries := []string{
		"claude.ai",
		"www.claude.ai",
		"anthropic.com",
		"console.anthropic.com",
		"openai.com",
		"api.openai.com",
		"edge.cdn.cloudflare.net",
		"a.b.cdn.cloudflare.net",
		"api.v2.github.com",
		"中文.测试.cn",
		"EXAMPLE.ORG",
		"sub.example.org",
		"unmatched.invalid",
	}
	for _, q := range queries {
		require.Equal(t, orig.Has(q), mapped.Has(q), "query mismatch for %q", q)
	}

	var origKeys, mappedKeys []string
	orig.Foreach(func(k string) bool { origKeys = append(origKeys, k); return true })
	mapped.Foreach(func(k string) bool { mappedKeys = append(mappedKeys, k); return true })
	require.Equal(t, origKeys, mappedKeys)

	var origBin, mappedBin bytes.Buffer
	require.NoError(t, orig.WriteBin(&origBin))
	require.NoError(t, mapped.WriteBin(&mappedBin))
	require.Equal(t, origBin.Bytes(), mappedBin.Bytes())

	// Wrong SHA-256 or byte length must be rejected.
	badSum := sum
	badSum[0] ^= 0xff
	_, _, err = trie.OpenFlatDomainSetFile(flatPath, badSum, srcLen)
	require.ErrorIs(t, err, trie.ErrInvalidFlatDomainSet)

	_, _, err = trie.OpenFlatDomainSetFile(flatPath, sum, srcLen+1)
	require.ErrorIs(t, err, trie.ErrInvalidFlatDomainSet)
}

func TestDomainSetFlatRejectsCorruptHeadersAndIndices(t *testing.T) {
	var builder trie.DomainSetBuilder
	for i := range 64 {
		require.NoError(t, builder.Insert("+."+string(rune('a'+(i%26)))+".example.com"))
	}
	orig := builder.Build()
	src := []byte("source-mrs")
	sum := sha256.Sum256(src)
	valid, err := trie.MarshalDomainSetFlat(orig, sum, uint64(len(src)), 64)
	require.NoError(t, err)

	writeAndExpectInvalid := func(name string, mutate func(b []byte) []byte) {
		t.Run(name, func(t *testing.T) {
			cp := append([]byte(nil), valid...)
			cp = mutate(cp)
			p := filepath.Join(t.TempDir(), name+".flat")
			require.NoError(t, trie.WriteFlatFileAtomic(p, cp))
			_, _, openErr := trie.OpenFlatDomainSetFile(p, sum, uint64(len(src)))
			require.Error(t, openErr)
		})
	}

	writeAndExpectInvalid("bad-magic", func(b []byte) []byte {
		b[0] = 'X'
		return b
	})
	writeAndExpectInvalid("bad-version", func(b []byte) []byte {
		binary.LittleEndian.PutUint32(b[8:12], 99)
		return b
	})
	writeAndExpectInvalid("bad-endian-tag", func(b []byte) []byte {
		binary.BigEndian.PutUint32(b[12:16], 0x04030201)
		return b
	})
	writeAndExpectInvalid("truncated-body", func(b []byte) []byte {
		return b[:len(b)-8]
	})
	writeAndExpectInvalid("trailing-garbage", func(b []byte) []byte {
		return append(b, make([]byte, 8)...)
	})
	writeAndExpectInvalid("unaligned-section-offset", func(b []byte) []byte {
		off := binary.LittleEndian.Uint64(b[64:72])
		binary.LittleEndian.PutUint64(b[64:72], off+4)
		return b
	})
	writeAndExpectInvalid("corrupt-ranks", func(b []byte) []byte {
		ranksOff := binary.LittleEndian.Uint64(b[64+3*16 : 72+3*16])
		binary.LittleEndian.PutUint32(b[ranksOff:ranksOff+4], 12345)
		return b
	})
	writeAndExpectInvalid("corrupt-selects-oob", func(b []byte) []byte {
		selectsOff := binary.LittleEndian.Uint64(b[64+4*16 : 72+4*16])
		binary.LittleEndian.PutUint32(b[selectsOff:selectsOff+4], 0x7fffffff)
		return b
	})
}

func TestDomainSetFlatRejectsLoudsEdgeCountViolationAndHandlesEmptySet(t *testing.T) {
	// 1) Empty DomainSet (nil) round-trips cleanly with nodes == 0 / all sections empty.
	src := []byte("empty-mrs")
	sum := sha256.Sum256(src)
	emptyFlat, err := trie.MarshalDomainSetFlat(nil, sum, uint64(len(src)), 0)
	require.NoError(t, err)
	emptySet, emptyCount, err := trie.UnmarshalDomainSetFlat(emptyFlat, sum, uint64(len(src)), nil)
	require.NoError(t, err)
	require.Nil(t, emptySet)
	require.Zero(t, emptyCount)

	// 2) Exact LOUDS edge-count violation reproducer:
	//    words=1, labelBitmap=[]uint64{1<<5}, labels=[]byte("abcde"),
	//    ranks=[]int32{0,1}, selects=[]int32{5}, leaves=[]uint64{0}.
	//    Satisfies nodes + len(labels) == 6 == 64 - clz(1<<5), but len(labels)=5 != nodes-1=0.
	const headerSize = 144
	sections := [5][]byte{
		make([]byte, 8), // leaves: []uint64{0}
		make([]byte, 8), // labelBitmap: []uint64{1 << 5}
		[]byte("abcde"), // labels: 5 edges with only 1 node!
		make([]byte, 8), // ranks: []int32{0, 1}
		make([]byte, 4), // selects: []int32{5}
	}
	binary.LittleEndian.PutUint64(sections[1], 1<<5)
	binary.LittleEndian.PutUint32(sections[3][0:4], 0)
	binary.LittleEndian.PutUint32(sections[3][4:8], 1)
	binary.LittleEndian.PutUint32(sections[4][0:4], 5)

	totalWords := (headerSize + 8 + 8 + 8 + 8 + 8) / 8
	alignedBacking := make([]uint64, totalWords)
	buf := bytes.NewBuffer(nil)
	hdr := make([]byte, headerSize)
	copy(hdr[0:8], trie.FlatMrsMagic)
	binary.LittleEndian.PutUint32(hdr[8:12], 1)
	binary.NativeEndian.PutUint32(hdr[12:16], 0x04030201)
	binary.LittleEndian.PutUint64(hdr[16:24], uint64(len(src)))
	copy(hdr[24:56], sum[:])
	binary.LittleEndian.PutUint64(hdr[56:64], 1)

	cursor := uint64(headerSize)
	for i, sec := range sections {
		binary.LittleEndian.PutUint64(hdr[64+i*16:72+i*16], cursor)
		binary.LittleEndian.PutUint64(hdr[72+i*16:80+i*16], uint64(len(sec)))
		padded := (uint64(len(sec)) + 7) &^ 7
		cursor += padded
	}
	buf.Write(hdr)
	for _, sec := range sections {
		buf.Write(sec)
		if pad := (-len(sec)) & 7; pad > 0 {
			buf.Write(make([]byte, pad))
		}
	}
	rawBytes := buf.Bytes()
	require.Equal(t, len(alignedBacking)*8, len(rawBytes))

	// Copy through WriteFlatFileAtomic + OpenFlatDomainSetFile (page-aligned mmap) and check rejection.
	badPath := filepath.Join(t.TempDir(), "bad-louds.flat")
	require.NoError(t, trie.WriteFlatFileAtomic(badPath, rawBytes))
	_, _, err = trie.OpenFlatDomainSetFile(badPath, sum, uint64(len(src)))
	require.ErrorIs(t, err, trie.ErrInvalidFlatDomainSet)
}

func TestDomainSetFlatConcurrentReadsAcrossReloadAndGC(t *testing.T) {
	dir := t.TempDir()
	buildMapped := func(tag string, suffix string) *trie.DomainSet {
		var b trie.DomainSetBuilder
		require.NoError(t, b.Insert("+."+suffix))
		src := []byte(tag)
		sum := sha256.Sum256(src)
		img, err := trie.MarshalDomainSetFlat(b.Build(), sum, uint64(len(src)), 1)
		require.NoError(t, err)
		p := filepath.Join(dir, tag+".flat")
		require.NoError(t, trie.WriteFlatFileAtomic(p, img))
		ds, _, err := trie.OpenFlatDomainSetFile(p, sum, uint64(len(src)))
		require.NoError(t, err)
		return ds
	}

	active := buildMapped("v1", "alpha.example")
	var mu sync.RWMutex
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 400 {
				mu.RLock()
				cur := active
				mu.RUnlock()
				_ = cur.Has("api.alpha.example")
				_ = cur.Has("api.beta.example")
			}
		}()
	}

	for i := range 12 {
		suffix := "alpha.example"
		if i%2 == 1 {
			suffix = "beta.example"
		}
		next := buildMapped("reload-"+string(rune('a'+i)), suffix)
		mu.Lock()
		active = next
		mu.Unlock()
		runtime.GC()
	}
	wg.Wait()
	runtime.GC()
}
