//go:build windows

package constant

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A real NTFS junction above the home dir — how AppData is commonly
// redirected to another drive. Go >= 1.23 reports junctions as
// ModeIrregular without ModeDir and filepath.EvalSymlinks fails through
// them; the safe-path check must still accept the home dir's own files.

func junctionOrSkip(t *testing.T, link, target string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("mklink /J failed on CI: %v: %s", err, out)
		}
		t.Skipf("mklink /J unavailable: %v: %s", err, out)
	}
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("junction lstat: %v", err)
	}
	if !mayRedirect(fi.Mode()) {
		t.Fatalf("mklink /J mode = %v, want a Windows name surrogate", fi.Mode())
	}
}

func TestIsSafePathHomeBehindRealJunction(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real-roaming")
	home := filepath.Join(real, "com.yueto", "YueLink")
	if err := os.MkdirAll(filepath.Join(home, "ruleset", "yueto"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "ruleset", "yueto", "epic.mrs"), []byte{0x28, 0xB5, 0x2F, 0xFD}, 0o644); err != nil {
		t.Fatal(err)
	}
	roaming := filepath.Join(base, "RoamingRoot")
	junctionOrSkip(t, roaming, real)
	viaJunction := filepath.Join(roaming, "com.yueto", "YueLink")
	if _, err := filepath.EvalSymlinks(viaJunction); err != nil {
		t.Logf("EvalSymlinks through the junction fails as expected on this Go: %v", err)
	}

	p := &path{homeDir: viaJunction}
	if !p.IsSafePath("./ruleset/yueto/epic.mrs") {
		t.Fatal("home reached through a junction rejected its own ruleset")
	}
	if !p.IsSafePath("ruleset/yueto/later.mrs") {
		t.Fatal("home reached through a junction rejected a provider not yet downloaded")
	}
	target := filepath.Join(viaJunction, "ruleset", "yueto", "fresh.mrs")
	if err := p.WriteFileBeneath(target, []byte("ok"), 0o644); err != nil {
		t.Fatalf("provider write through a junction-reached home failed: %v", err)
	}
}

func TestIsSafePathRejectsJunctionPlantedInHome(t *testing.T) {
	home, outside := testHome(t)
	junctionOrSkip(t, filepath.Join(home, "ruleset"), outside)
	p := &path{homeDir: home}
	if p.IsSafePath("ruleset/x.mrs") {
		t.Fatal("a junction inside home leading out of it was accepted")
	}
	if err := p.WriteFileBeneath(filepath.Join(home, "ruleset", "x.mrs"), []byte("x"), 0o644); err == nil {
		t.Fatal("write through a junction leading out of home succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, "x.mrs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file appeared outside home: %v", err)
	}
}

func TestIsSafePathAcceptsJunctionThatStaysInside(t *testing.T) {
	home, _ := testHome(t)
	real := filepath.Join(home, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "epic.mrs"), []byte{0x28, 0xB5, 0x2F, 0xFD}, 0o644); err != nil {
		t.Fatal(err)
	}
	junctionOrSkip(t, filepath.Join(home, "ruleset"), real)
	p := &path{homeDir: home}
	if !p.IsSafePath("ruleset/x.mrs") {
		t.Fatal("a junction inside home whose target stays inside was rejected")
	}
	if !p.IsSafePath("ruleset/epic.mrs") {
		t.Fatal("an existing file under an inside junction was rejected")
	}
}
