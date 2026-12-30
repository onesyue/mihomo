package constant

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// surrogateInfo is a directory entry Go reports for a Windows junction or
// mount point since 1.23: ModeIrregular and not a directory, so
// filepath.EvalSymlinks does not follow it.
type surrogateInfo struct{ fs.FileInfo }

func (surrogateInfo) Mode() fs.FileMode { return fs.ModeIrregular | 0o666 }
func (surrogateInfo) IsDir() bool       { return false }

// TestJunctionLeftByEvalSymlinksIsResolvedByReadlink reproduces the Windows
// failure of TestIsSafePathRejectsJunctionPlantedInHome without a junction.
// EvalSymlinks returns the junction path unchanged (or ENOTDIR once the path
// continues through it). The escape is accepted unless os.Readlink's target
// is what the check trusts.
func TestJunctionLeftByEvalSymlinksIsResolvedByReadlink(t *testing.T) {
	home, outside := testHome(t)
	junction := filepath.Join(home, "ruleset")
	mid := filepath.Join(home, "mid")
	real := filepath.Join(home, "real")
	for _, dir := range []string{junction, mid, real} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(real, "epic.mrs"), []byte("m"), 0o644); err != nil {
		t.Fatal(err)
	}

	prevEval, prevLstat, prevReadlink := evalSymlinks, lstat, readlink
	t.Cleanup(func() {
		evalSymlinks, lstat, readlink = prevEval, prevLstat, prevReadlink
	})

	surrogate := map[string]bool{junction: true, mid: true}
	lstat = func(name string) (fs.FileInfo, error) {
		fi, err := prevLstat(name)
		if err != nil {
			return nil, err
		}
		if surrogate[filepath.Clean(name)] {
			return surrogateInfo{FileInfo: fi}, nil
		}
		return fi, nil
	}
	// Windows EvalSymlinks: the junction itself is returned as-is, and any
	// path that continues through it fails with ENOTDIR.
	evalSymlinks = func(name string) (string, error) {
		name = filepath.Clean(name)
		if surrogate[name] {
			return name, nil
		}
		sep := string(filepath.Separator)
		for link := range surrogate {
			if strings.HasPrefix(name, link+sep) {
				return "", &os.PathError{Op: "lstat", Path: name, Err: syscall.ENOTDIR}
			}
		}
		return prevEval(name)
	}
	readlink = func(name string) (string, error) {
		if surrogate[filepath.Clean(name)] {
			return "", os.ErrInvalid
		}
		return prevReadlink(name)
	}

	p := &path{homeDir: home}
	if !p.IsSafePath("proxies/a.yaml") {
		t.Fatal("ordinary relative path rejected while a junction exists elsewhere in home")
	}

	t.Run("absolute escape", func(t *testing.T) {
		readlink = func(name string) (string, error) {
			if filepath.Clean(name) == junction {
				return outside, nil
			}
			return prevReadlink(name)
		}
		if p.IsSafePath("ruleset/x.mrs") {
			t.Fatal("junction left unfollowed by EvalSymlinks was accepted")
		}
		if p.IsSafePath(filepath.Join(home, "ruleset", "nested", "y.mrs")) {
			t.Fatal("nested path under an escaping junction was accepted")
		}
		if err := p.WriteFileBeneath(filepath.Join(home, "ruleset", "x.mrs"), []byte("x"), 0o644); err == nil {
			t.Fatal("write through an escaping junction succeeded")
		}
		if _, err := os.Stat(filepath.Join(outside, "x.mrs")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("file appeared outside home: %v", err)
		}
	})

	t.Run("relative escape", func(t *testing.T) {
		readlink = func(name string) (string, error) {
			if filepath.Clean(name) == junction {
				return filepath.Join("..", "outside"), nil
			}
			return prevReadlink(name)
		}
		if p.IsSafePath("ruleset/x.mrs") {
			t.Fatal("relative junction target escaping home was accepted")
		}
	})

	t.Run("chained escape", func(t *testing.T) {
		readlink = func(name string) (string, error) {
			switch filepath.Clean(name) {
			case junction:
				return mid, nil
			case mid:
				return outside, nil
			default:
				return prevReadlink(name)
			}
		}
		if p.IsSafePath("ruleset/x.mrs") {
			t.Fatal("a chain of junctions leading out of home was accepted")
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		readlink = func(name string) (string, error) {
			if filepath.Clean(name) == junction {
				return "", syscall.EIO
			}
			return prevReadlink(name)
		}
		if p.IsSafePath("ruleset/x.mrs") {
			t.Fatal("junction whose target cannot be read was accepted")
		}
	})

	t.Run("stays inside", func(t *testing.T) {
		readlink = func(name string) (string, error) {
			if filepath.Clean(name) == junction {
				return real, nil
			}
			return prevReadlink(name)
		}
		if !p.IsSafePath("ruleset/x.mrs") {
			t.Fatal("junction whose target stays inside home was rejected")
		}
		if !p.IsSafePath("ruleset/epic.mrs") {
			t.Fatal("existing file under an inside junction was rejected")
		}
		readlink = func(name string) (string, error) {
			if filepath.Clean(name) == junction {
				return "real", nil
			}
			return prevReadlink(name)
		}
		if !p.IsSafePath("ruleset/later.mrs") {
			t.Fatal("relative junction target inside home was rejected")
		}
	})
}
