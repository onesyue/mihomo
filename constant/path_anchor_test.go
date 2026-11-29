package constant

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// YueLink: the home dir may live anywhere the app, the user or Windows put
// it — another drive, a redirected AppData, a junction or a folder-mounted
// volume above it. Since Go 1.23 filepath.EvalSymlinks fails with ENOTDIR on
// Windows for any path that crosses a junction or mount point, so a check
// that resolved the home dir's ancestors rejected every provider in it and
// the core refused to start. These tests reproduce that platform by making
// resolution fail for everything beneath one ancestor.

// unresolvableAncestor makes evalSymlinks fail for anchor and everything
// beneath it, the way Windows Go >= 1.23 behaves beneath a junction.
func unresolvableAncestor(t *testing.T, anchor string) {
	t.Helper()
	prev := evalSymlinks
	t.Cleanup(func() { evalSymlinks = prev })
	evalSymlinks = func(p string) (string, error) {
		if p == anchor || strings.HasPrefix(p, anchor+string(filepath.Separator)) {
			return "", &os.PathError{Op: "readlink", Path: p, Err: syscall.ENOTDIR}
		}
		return prev(p)
	}
}

// redirectedHome lays out <base>/redirected/com.yueto/YueLink with a seeded
// ruleset, the shape of a data dir under a redirected AppData.
func redirectedHome(t *testing.T) (home, redirected, outside string) {
	t.Helper()
	base := t.TempDir()
	redirected = filepath.Join(base, "redirected")
	home = filepath.Join(redirected, "com.yueto", "YueLink")
	outside = filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(home, "ruleset", "yueto"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "ruleset", "yueto", "epic.mrs"), []byte{0x28, 0xB5, 0x2F, 0xFD}, 0o644); err != nil {
		t.Fatal(err)
	}
	return home, redirected, outside
}

func TestIsSafePathHomeUnderUnresolvableAncestor(t *testing.T) {
	home, redirected, _ := redirectedHome(t)
	unresolvableAncestor(t, redirected)
	if _, err := evalSymlinks(home); err == nil {
		t.Fatal("precondition: home must be unresolvable in this test")
	}
	p := &path{homeDir: home}

	for _, rel := range []string{
		"./ruleset/yueto/epic.mrs",         // seeded, exists
		"ruleset/yueto/not-yet.mrs",        // provider not downloaded yet
		filepath.Join("cache", "new.db"),   // whole subtree missing
		filepath.Join(home, "config.yaml"), // absolute, inside home
	} {
		if !p.IsSafePath(rel) {
			t.Errorf("IsSafePath(%q) = false for a home dir whose ancestor cannot be resolved", rel)
		}
	}

	root, rel, ok := p.SafeRoot("ruleset/yueto/epic.mrs")
	if !ok || root != home || rel != filepath.Join("ruleset", "yueto", "epic.mrs") {
		t.Fatalf("SafeRoot = (%q, %q, %v), want (%q, ruleset/yueto/epic.mrs, true)", root, rel, ok, home)
	}
	target := filepath.Join(home, "ruleset", "yueto", "fresh.mrs")
	if err := p.WriteFileBeneath(target, []byte("ok"), 0o644); err != nil {
		t.Fatalf("provider write under a redirected home failed: %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "ok" {
		t.Fatalf("content = %q", got)
	}
}

func TestIsSafePathUnresolvableAncestorStillRefusesEscapes(t *testing.T) {
	home, redirected, outside := redirectedHome(t)
	symlinkOrSkip(t, outside, filepath.Join(home, "proxies"))
	unresolvableAncestor(t, redirected)
	p := &path{homeDir: home}

	if p.IsSafePath("proxies/x.yaml") {
		t.Fatal("a link below the home dir was accepted although it cannot be proven inside")
	}
	if err := p.WriteFileBeneath(filepath.Join(home, "proxies", "x.yaml"), []byte("x"), 0o644); err == nil {
		t.Fatal("write through a link below the home dir succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, "x.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file appeared outside home: %v", err)
	}
	if p.IsSafePath(filepath.Join(outside, "y.yaml")) {
		t.Fatal("a path outside the home dir was accepted")
	}
	if p.IsSafePath("../../outside/y.yaml") {
		t.Fatal("a relative path climbing out of the home dir was accepted")
	}
}

func TestIsSafePathHomeOnOtherVolumeLikeRoot(t *testing.T) {
	// A data dir that is not under the user's profile at all (another drive,
	// a custom data dir) is just another absolute home: no part of the
	// check may depend on where it sits relative to os.UserHomeDir.
	home, _, outside := redirectedHome(t)
	p := &path{homeDir: home}
	if !p.IsSafePath("ruleset/yueto/epic.mrs") {
		t.Fatal("ruleset in a data dir outside the profile was rejected")
	}
	if p.IsSafePath(filepath.Join(outside, "z")) {
		t.Fatal("sibling of the data dir was accepted")
	}
}

func TestMayRedirect(t *testing.T) {
	cases := []struct {
		mode os.FileMode
		want bool
	}{
		{0o644, false},
		{os.ModeDir | 0o755, false},
		{os.ModeSymlink, true},
		{os.ModeIrregular, true},               // junction / mount point (no ModeDir since Go 1.23)
		{os.ModeIrregular | os.ModeDir, false}, // non-surrogate reparse dir, e.g. cloud placeholder
	}
	for _, c := range cases {
		if got := mayRedirect(c.mode); got != c.want {
			t.Errorf("mayRedirect(%v) = %v, want %v", c.mode, got, c.want)
		}
	}
}
