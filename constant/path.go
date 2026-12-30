package constant

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	P "path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/constant/features"
)

const Name = "mihomo"

var (
	GeositeName   = "GeoSite.dat"
	GeoipName     = "GeoIP.dat"
	ASNName       = "ASN.mmdb"
	BundleMRSName = "BundleMRS.7z"
)

// Path is used to get the configuration path
//
// on Unix systems, `$HOME/.config/mihomo`.
// on Windows, `%USERPROFILE%/.config/mihomo`.
var Path = func() *path {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		homeDir, _ = os.Getwd()
	}
	allowUnsafePath, _ := strconv.ParseBool(os.Getenv("SKIP_SAFE_PATH_CHECK"))
	if Hardened {
		// YueLink: a privileged helper runs this process on behalf of an
		// unprivileged user. The escape hatches below exist for operators
		// who own the whole machine; honouring them here would hand the
		// config author the helper's privileges.
		allowUnsafePath = false
	}
	homeDir = P.Join(homeDir, ".config", Name)

	if _, err = os.Stat(homeDir); err != nil {
		if configHome, ok := os.LookupEnv("XDG_CONFIG_HOME"); ok {
			homeDir = P.Join(configHome, Name)
		}
	}

	var safePaths []string
	safePathsEnv := os.Getenv("SAFE_PATHS")
	if Hardened {
		safePathsEnv = ""
	}
	for _, safePath := range filepath.SplitList(safePathsEnv) {
		safePath = strings.TrimSpace(safePath)
		if len(safePath) == 0 {
			continue
		}
		safePaths = append(safePaths, safePath)
	}

	return &path{homeDir: homeDir, configFile: "config.yaml", allowUnsafePath: allowUnsafePath, safePaths: safePaths}
}()

type path struct {
	homeDir         string
	configFile      string
	allowUnsafePath bool
	safePaths       []string
}

// SetHomeDir is used to set the configuration path
func SetHomeDir(root string) {
	Path.homeDir = root
}

// SetConfig is used to set the configuration file
func SetConfig(file string) {
	Path.configFile = file
}

func (p *path) HomeDir() string {
	return p.homeDir
}

func (p *path) Config() string {
	return p.configFile
}

// Resolve return a absolute path or a relative path with homedir
func (p *path) Resolve(path string) string {
	if !filepath.IsAbs(path) {
		return filepath.Join(p.HomeDir(), path)
	}
	return path
}

// IsSafePath return true if path is a subpath of homedir (or in the SAFE_PATHS environment variable)
//
// YueLink: the check is made twice — once on the lexical path and once on
// the components that exist below the safe path. Upstream compared the
// literal strings only, so `<home>/ruleset -> /etc` passed the check and a
// provider write to `ruleset/x` landed in /etc. When mihomo runs under a
// privileged helper that is a local privilege escalation. See
// confinedBelow for what the second check examines and why it stops at the
// safe path itself.
func (p *path) IsSafePath(path string) bool {
	if p.allowUnsafePath || features.CMFA {
		return true
	}
	path = p.Resolve(path)
	for _, safePath := range p.SafePaths() {
		if !isLocalTo(safePath, path) {
			continue
		}
		if !filepath.IsAbs(path) || !filepath.IsAbs(safePath) {
			// No filesystem anchor to resolve against (an empty home dir in
			// unit tests); the lexical check is all that can be made.
			return true
		}
		if confinedBelow(safePath, path) {
			return true
		}
	}
	return false
}

// SafeRoot returns the safe path that contains path, and path relative to
// it, using the same double check as IsSafePath. Writers open the returned
// root with os.OpenRoot so that no component can be swapped for a link that
// escapes it between the check and the write.
func (p *path) SafeRoot(path string) (root string, rel string, ok bool) {
	path = p.Resolve(path)
	if !filepath.IsAbs(path) {
		return "", "", false
	}
	for _, safePath := range p.SafePaths() {
		if !filepath.IsAbs(safePath) || !isLocalTo(safePath, path) {
			continue
		}
		if !confinedBelow(safePath, path) {
			continue
		}
		// The lexical remainder, not the resolved one: the writer must see
		// (and refuse) a link in the final component, not silently write
		// to wherever it points. The root is the safe path as configured;
		// os.OpenRoot follows whatever leads to it (the anchor's own
		// location) and confines everything below it.
		r, err := filepath.Rel(safePath, path)
		if err != nil || !filepath.IsLocal(r) {
			continue
		}
		return filepath.Clean(safePath), r, true
	}
	return "", "", false
}

// AllowUnsafePath reports whether the operator disabled the safe path check.
func (p *path) AllowUnsafePath() bool {
	return p.allowUnsafePath || features.CMFA
}

func isLocalTo(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	return err == nil && filepath.IsLocal(rel)
}

// confinedBelow reports whether path, already known to be lexically inside
// safePath, is also physically inside it: no existing component strictly
// below safePath is a link (or, on Windows, a junction or other name
// surrogate) that leads out of it.
//
// Only the components below the safe path are examined. Where the safe path
// itself lives — another drive, a redirected AppData, a junction or a
// folder-mounted volume above it — is chosen by the app, the user or the OS,
// not by the config author, and resolving it never added protection: the
// check compared two paths that both pass through the same ancestors. It did
// make every path unusable whenever an ancestor could not be resolved: since
// Go 1.23 filepath.EvalSymlinks fails (ENOTDIR) on Windows for any path that
// crosses a junction or mount point, so a data directory under a redirected
// AppData rejected all of its own providers ("path is not subpath of home
// directory or SAFE_PATHS") and the core could not start.
//
// When a link does exist below the safe path, its target is resolved and
// must still be inside. filepath.EvalSymlinks follows symlinks, but on
// Windows it does not follow junctions or mount points: since Go 1.23 those
// name surrogates are ModeIrregular and not directories, so EvalSymlinks
// returns the junction's own path when it is the last component and fails
// with ENOTDIR when the path continues through one. Either result is still
// lexically inside the safe path, which is how a junction planted in the
// home dir was accepted. os.Readlink returns that reparse target. A target
// outside the safe path, or one that cannot be read, is rejected. A link
// that cannot be resolved is not provably inside and is rejected.
func confinedBelow(safePath, path string) bool {
	rel, err := filepath.Rel(safePath, path)
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	if rel == "." {
		return true
	}
	cur := filepath.Clean(safePath)
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			// Nothing from here down exists yet, so nothing can be a link.
			return true
		}
		if err != nil {
			return false
		}
		if mayRedirect(fi.Mode()) {
			return linkStaysInside(safePath, path)
		}
	}
	return true
}

// mayRedirect reports whether an entry can send a lookup somewhere else: a
// symlink, or on Windows a reparse point Go does not report as a directory
// (junctions and mount points are name surrogates and lose ModeDir; other
// reparse directories, such as cloud-file placeholders, keep it and do not
// redirect names).
func mayRedirect(m fs.FileMode) bool {
	return m&fs.ModeSymlink != 0 || (m&fs.ModeIrregular != 0 && !m.IsDir())
}

// linkStaysInside is the full check for a path that crosses a link below
// the safe path: both sides resolved, the result still inside. Resolution
// follows Windows junctions via os.Readlink; see resolveExistingPrefix.
func linkStaysInside(safePath, path string) bool {
	realPath, ok := resolveExistingPrefix(path)
	if !ok {
		return false
	}
	realSafe, ok := resolveExistingPrefix(safePath)
	if !ok {
		return false
	}
	return isLocalTo(realSafe, realPath)
}

// evalSymlinks, lstat and readlink are the filesystem operations the
// safe-path check uses. Tests replace them to reproduce a platform where an
// ancestor cannot be resolved, and Windows junction behaviour: EvalSymlinks
// leaves the junction in place while Readlink returns its target.
var (
	evalSymlinks = filepath.EvalSymlinks
	lstat        = os.Lstat
	readlink     = os.Readlink
)

// resolveExistingPrefix resolves every symlink and Windows name surrogate in
// the longest existing prefix of path and re-appends the components that do
// not exist yet (they cannot be links). It fails when a component exists but
// cannot be resolved, or when a reparse target cannot be read.
func resolveExistingPrefix(path string) (string, bool) {
	path = filepath.Clean(path)
	var missing []string
	followed := 0
	for range 4096 {
		next, didFollow, ok := retargetUnfollowedReparse(path)
		if !ok {
			return "", false
		}
		if didFollow {
			followed++
			if followed > 255 {
				return "", false
			}
			path = next
			continue
		}
		if resolved, err := evalSymlinks(path); err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return resolved, true
		}
		if _, err := lstat(path); !errors.Is(err, fs.ErrNotExist) {
			// It exists (a dangling or looping link, or an entry we may not
			// traverse): where it points cannot be proven.
			return "", false
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", false
		}
		missing = append(missing, filepath.Base(path))
		path = parent
	}
	return "", false
}

// isUnfollowedReparse reports a Windows junction or mount point.
// filepath.EvalSymlinks follows symlinks only. Since Go 1.23 a name
// surrogate is ModeIrregular and not a directory, so EvalSymlinks does not
// walk it.
func isUnfollowedReparse(m fs.FileMode) bool {
	return m&fs.ModeSymlink == 0 && m&fs.ModeIrregular != 0 && !m.IsDir()
}

// retargetUnfollowedReparse replaces the first junction or mount point in
// path with the target os.Readlink returns, keeping any remainder. Symlinks
// are left for filepath.EvalSymlinks. ok is false when that target cannot
// be read or the substitution makes no progress.
func retargetUnfollowedReparse(path string) (next string, followed bool, ok bool) {
	path = filepath.Clean(path)
	vol := filepath.VolumeName(path)
	rest := path[len(vol):]
	if rest == "" || rest == "." || rest == string(filepath.Separator) {
		return path, false, true
	}
	cur := vol
	if rest[0] == filepath.Separator {
		cur += string(filepath.Separator)
		rest = rest[1:]
	}
	parts := strings.Split(rest, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		nextCur := filepath.Join(cur, part)
		fi, err := lstat(nextCur)
		if errors.Is(err, fs.ErrNotExist) {
			return path, false, true
		}
		if err != nil {
			return "", false, false
		}
		if !isUnfollowedReparse(fi.Mode()) {
			cur = nextCur
			continue
		}
		target, err := readlink(nextCur)
		if err != nil || target == "" {
			return "", false, false
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(cur, target)
		}
		for _, remain := range parts[i+1:] {
			if remain == "" || remain == "." {
				continue
			}
			target = filepath.Join(target, remain)
		}
		target = filepath.Clean(target)
		if target == path {
			return "", false, false
		}
		return target, true, true
	}
	return path, false, true
}

func (p *path) SafePaths() []string {
	return append([]string{p.homeDir}, p.safePaths...) // add homedir to safePaths
}

func (p *path) ErrNotSafePath(path string) error {
	return ErrNotSafePath{Path: path, SafePaths: p.SafePaths()}
}

type ErrNotSafePath struct {
	Path      string
	SafePaths []string
}

func (e ErrNotSafePath) Error() string {
	return fmt.Sprintf("path is not subpath of home directory or SAFE_PATHS: %s \n allowed paths: %s", e.Path, e.SafePaths)
}

func (p *path) GetPathByHash(prefix, name string) string {
	hash := utils.MakeHash([]byte(name))
	filename := hash.String()
	return filepath.Join(p.HomeDir(), prefix, filename)
}

func (p *path) MMDB() string {
	files, err := os.ReadDir(p.homeDir)
	if err != nil {
		return ""
	}
	for _, fi := range files {
		if fi.IsDir() {
			// 目录则直接跳过
			continue
		} else {
			if strings.EqualFold(fi.Name(), "Country.mmdb") ||
				strings.EqualFold(fi.Name(), "geoip.db") ||
				strings.EqualFold(fi.Name(), "geoip.metadb") {
				GeoipName = fi.Name()
				return P.Join(p.homeDir, fi.Name())
			}
		}
	}
	return P.Join(p.homeDir, "geoip.metadb")
}

func (p *path) ASN() string {
	files, err := os.ReadDir(p.homeDir)
	if err != nil {
		return ""
	}
	for _, fi := range files {
		if fi.IsDir() {
			// 目录则直接跳过
			continue
		} else {
			if strings.EqualFold(fi.Name(), "ASN.mmdb") {
				ASNName = fi.Name()
				return P.Join(p.homeDir, fi.Name())
			}
		}
	}
	return P.Join(p.homeDir, ASNName)
}

func (p *path) BundleMRS() string {
	files, err := os.ReadDir(p.homeDir)
	if err != nil {
		return ""
	}
	for _, fi := range files {
		if fi.IsDir() {
			// 目录则直接跳过
			continue
		} else {
			if strings.EqualFold(fi.Name(), "BundleMRS.7z") {
				BundleMRSName = fi.Name()
				return P.Join(p.homeDir, fi.Name())
			}
		}
	}
	return P.Join(p.homeDir, BundleMRSName)
}

func (p *path) OldCache() string {
	return P.Join(p.homeDir, ".cache")
}

func (p *path) Cache() string {
	return P.Join(p.homeDir, "cache.db")
}

func (p *path) GeoIP() string {
	files, err := os.ReadDir(p.homeDir)
	if err != nil {
		return ""
	}
	for _, fi := range files {
		if fi.IsDir() {
			// 目录则直接跳过
			continue
		} else {
			if strings.EqualFold(fi.Name(), "GeoIP.dat") {
				GeoipName = fi.Name()
				return P.Join(p.homeDir, fi.Name())
			}
		}
	}
	return P.Join(p.homeDir, "GeoIP.dat")
}

func (p *path) GeoSite() string {
	files, err := os.ReadDir(p.homeDir)
	if err != nil {
		return ""
	}
	for _, fi := range files {
		if fi.IsDir() {
			// 目录则直接跳过
			continue
		} else {
			if strings.EqualFold(fi.Name(), "GeoSite.dat") {
				GeositeName = fi.Name()
				return P.Join(p.homeDir, fi.Name())
			}
		}
	}
	return P.Join(p.homeDir, "GeoSite.dat")
}

func (p *path) GetAssetLocation(file string) string {
	return P.Join(p.homeDir, file)
}

func (p *path) GetExecutableFullPath() string {
	exePath, err := os.Executable()
	if err != nil {
		return "mihomo"
	}
	res, _ := filepath.EvalSymlinks(exePath)
	return res
}
