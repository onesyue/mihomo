package provider

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

const (
	rulesetFlatCacheSubdir = "ruleset-cache"
	rulesetFlatExt         = ".flat"
	rulesetFlatTouchAge    = 24 * time.Hour
	rulesetFlatMaxAge      = 14 * 24 * time.Hour
)

func resolveFlatMrsCachePath(mrsBytes []byte) (cachePath string, cacheDir string, sum [32]byte, srcLen uint64, ok bool) {
	if len(mrsBytes) == 0 || !trie.SupportsReadOnlyMmap() {
		return "", "", [32]byte{}, 0, false
	}
	homeDir := C.Path.HomeDir()
	if homeDir == "" {
		return "", "", [32]byte{}, 0, false
	}
	homeInfo, err := os.Stat(homeDir)
	if err != nil || !homeInfo.IsDir() {
		return "", "", [32]byte{}, 0, false
	}

	dir := filepath.Join(homeDir, rulesetFlatCacheSubdir)
	if fi, lstatErr := os.Lstat(dir); lstatErr == nil {
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return "", "", [32]byte{}, 0, false
		}
	}

	sum = sha256.Sum256(mrsBytes)
	srcLen = uint64(len(mrsBytes))
	fileName := fmt.Sprintf("%x-%x%s", sum, srcLen, rulesetFlatExt)
	return filepath.Join(dir, fileName), dir, sum, srcLen, true
}

func loadDomainStrategyMrs(buf []byte, ds *domainStrategy) error {
	cachePath, cacheDir, sum, srcLen, cacheable := resolveFlatMrsCachePath(buf)
	if cacheable {
		if fi, err := os.Lstat(cachePath); err == nil {
			if fi.Mode().IsRegular() {
				if mappedSet, count, mapErr := trie.OpenFlatDomainSetFile(cachePath, sum, srcLen); mapErr == nil {
					ds.domainSet = mappedSet
					ds.count = count
					if time.Since(fi.ModTime()) > rulesetFlatTouchAge {
						now := time.Now()
						_ = os.Chtimes(cachePath, now, now)
					}
					return nil
				}
			}
			// Corrupt, mismatched, or non-regular cache artifact: discard and rebuild.
			_ = os.Remove(cachePath)
		}
	}

	if _, err := parseMrsIntoStrategy(buf, ds); err != nil {
		return err
	}

	if !cacheable || ds.domainSet == nil {
		return nil
	}

	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		log.Debugln("[RuleSet] ruleset-cache directory %s is not writable, keeping heap DomainSet: %s", cacheDir, err)
		return nil
	}
	if fi, err := os.Lstat(cacheDir); err != nil || fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return nil
	}

	flatImage, err := trie.MarshalDomainSetFlat(ds.domainSet, sum, srcLen, ds.count)
	if err != nil {
		log.Debugln("[RuleSet] marshal flat DomainSet failed, keeping heap DomainSet: %s", err)
		return nil
	}
	if err := trie.WriteFlatFileAtomic(cachePath, flatImage); err != nil {
		log.Debugln("[RuleSet] write flat DomainSet cache %s failed, keeping heap DomainSet: %s", cachePath, err)
		return nil
	}
	pruneFlatMrsCacheDir(cacheDir, filepath.Base(cachePath))

	mappedSet, count, err := trie.OpenFlatDomainSetFile(cachePath, sum, srcLen)
	if err != nil {
		log.Debugln("[RuleSet] mmap flat DomainSet cache %s failed, keeping heap DomainSet: %s", cachePath, err)
		return nil
	}

	// Replace temporary heap DomainSet slices with read-only file-backed mmap slices.
	ds.domainSet = mappedSet
	ds.count = count
	return nil
}

func pruneFlatMrsCacheDir(dir string, keepFile string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if trie.PruneFlatTempFile(dir, entry) {
			continue
		}
		name := entry.Name()
		if name == keepFile || !strings.HasSuffix(name, rulesetFlatExt) {
			continue
		}
		if info, infoErr := entry.Info(); infoErr == nil && time.Since(info.ModTime()) > rulesetFlatMaxAge {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}
