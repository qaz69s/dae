/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package nativeapi

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
)

// DefaultCoreUpdateRepo is the GitHub repository whose latest release
// POST /api/v1/core/upgrade installs when api.core_update_repo is left at its
// default.
const DefaultCoreUpdateRepo = "qaz69s/dae"

const (
	coreCheckTimeout          = 30 * time.Second
	coreUpgradeTimeout        = 300 * time.Second
	coreSmokeTestTimeout      = 10 * time.Second
	coreRestartDelay          = time.Second
	coreMaxDownloadBytes      = 128 << 20
	coreMaxBinaryBytes        = 256 << 20
	coreMaxDigestBytes        = 64 << 10
	coreMaxReleaseJSONBytes   = 4 << 20
	coreNewSuffix             = ".new"
	coreBackupSuffix          = ".bak"
	defaultGitHubAPIBase      = "https://api.github.com"
	defaultGitHubReleasesBase = "https://github.com"
)

// CoreUpgradeCheck is the 200 body of GET /api/v1/core/upgrade.
type CoreUpgradeCheck struct {
	Current         string `json:"current"`
	Latest          string `json:"latest"`
	Asset           string `json:"asset"`
	UpdateAvailable bool   `json:"update_available"`
	Source          string `json:"source"`
}

// CoreUpgradeAccepted is the 202 body of POST /api/v1/core/upgrade.
type CoreUpgradeAccepted struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Asset string `json:"asset"`
}

// coreBuildTarget is the platform a binary was built for, as recorded in its
// build information. GOARM, GOAMD64, GOMIPS and GORISCV64 keep their raw
// values (GOARM may read "7" or "6,softfloat").
type coreBuildTarget struct {
	GOOS      string
	GOARCH    string
	GOARM     string
	GOAMD64   string
	GOMIPS    string
	GORISCV64 string
}

// currentBuildTarget reads the running binary's target from its build info.
func currentBuildTarget() coreBuildTarget {
	t := coreBuildTarget{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return t
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "GOARM":
			t.GOARM = s.Value
		case "GOAMD64":
			t.GOAMD64 = s.Value
		case "GOMIPS", "GOMIPS64":
			t.GOMIPS = s.Value
		case "GORISCV64":
			t.GORISCV64 = s.Value
		}
	}
	return t
}

// coreFriendlyNames mirrors install/friendly-filenames.json, plus the
// softfloat MIPS builds the joey release adds. A test keeps the two in step.
var coreFriendlyNames = map[string]string{
	"linux-386":             "linux-x86_32",
	"linux-amd64v1":         "linux-x86_64",
	"linux-amd64v2":         "linux-x86_64_v2_sse",
	"linux-amd64v3":         "linux-x86_64_v3_avx2",
	"linux-arm5":            "linux-armv5",
	"linux-arm6":            "linux-armv6",
	"linux-arm7":            "linux-armv7",
	"linux-arm64":           "linux-arm64",
	"linux-mips64le":        "linux-mips64le",
	"linux-mips64":          "linux-mips64",
	"linux-mipsle":          "linux-mips32le",
	"linux-mips":            "linux-mips32",
	"linux-mipslesoftfloat": "linux-mips32le_softfloat",
	"linux-mipssoftfloat":   "linux-mips32_softfloat",
	"linux-riscv64":         "linux-riscv64",
	"linux-riscv64rva20u64": "linux-riscv64_rva20u64",
	"linux-riscv64rva22u64": "linux-riscv64_rva22u64",
	"linux-riscv64rva23u64": "linux-riscv64_rva23u64",
	"linux-loong64":         "linux-loongarch64",
	"linux-ppc64":           "linux-powerpc64",
	"linux-ppc64le":         "linux-powerpc64le",
	"linux-s390x":           "linux-s390x",
}

// coreAssetCandidates lists the release assets that run on target, best
// first: the exact build, then the builds a compatible CPU also runs.
func coreAssetCandidates(t coreBuildTarget) []string {
	if t.GOOS != "linux" {
		return nil
	}
	var keys []string
	switch t.GOARCH {
	case "amd64":
		level := 1
		if v := strings.TrimPrefix(t.GOAMD64, "v"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 1 {
				level = n
			}
		}
		for l := level; l >= 1; l-- {
			keys = append(keys, fmt.Sprintf("linux-amd64v%d", l))
		}
	case "arm":
		level := 7
		if v, _, _ := strings.Cut(t.GOARM, ","); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 5 {
				level = n
			}
		}
		for l := min(level, 7); l >= 5; l-- {
			keys = append(keys, fmt.Sprintf("linux-arm%d", l))
		}
	case "mips", "mipsle":
		// The current build runs here, so its float mode is the safe one.
		// A softfloat build runs on any CPU; a hardfloat build needs an FPU
		// or kernel emulation, so it is the last resort for a softfloat host.
		if t.GOMIPS == "softfloat" {
			keys = append(keys, "linux-"+t.GOARCH+"softfloat", "linux-"+t.GOARCH)
		} else {
			keys = append(keys, "linux-"+t.GOARCH, "linux-"+t.GOARCH+"softfloat")
		}
	case "riscv64":
		if t.GORISCV64 != "" {
			keys = append(keys, "linux-riscv64"+t.GORISCV64)
		}
		keys = append(keys, "linux-riscv64", "linux-riscv64rva20u64")
	default:
		keys = append(keys, "linux-"+t.GOARCH)
	}
	var assets []string
	seen := map[string]struct{}{}
	for _, key := range keys {
		friendly, ok := coreFriendlyNames[key]
		if !ok {
			continue
		}
		asset := "dae-" + friendly + ".zip"
		if _, dup := seen[asset]; dup {
			continue
		}
		seen[asset] = struct{}{}
		assets = append(assets, asset)
	}
	return assets
}

// coreBinaryName is the binary inside a release zip: dae-<friendly>.
func coreBinaryName(asset string) string {
	return strings.TrimSuffix(asset, ".zip")
}

// normalizeCoreVersion drops a leading "v" and the "-tidal" build suffix, so
// a release tag v2.1.4 and a binary reporting 2.1.4-tidal compare equal.
func normalizeCoreVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimSuffix(v, "-tidal")
	return v
}

func parseCoreSemver(v string) ([3]int, string, bool) {
	var out [3]int
	core, pre, _ := strings.Cut(v, "-")
	core, _, _ = strings.Cut(core, "+")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return out, "", false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, "", false
		}
		out[i] = n
	}
	return out, pre, true
}

// coreUpdateAvailable reports whether latest is newer than current. Two
// semantic versions compare numerically (a pre-release sorts before its
// release); anything else, such as an unstable-<date> build, counts as
// outdated whenever the normalized strings differ.
func coreUpdateAvailable(current, latest string) bool {
	c, l := normalizeCoreVersion(current), normalizeCoreVersion(latest)
	if l == "" || c == l {
		return false
	}
	cv, cpre, cok := parseCoreSemver(c)
	lv, lpre, lok := parseCoreSemver(l)
	if !cok || !lok {
		return true
	}
	for i := range 3 {
		if lv[i] != cv[i] {
			return lv[i] > cv[i]
		}
	}
	switch {
	case cpre == lpre:
		return false
	case lpre == "":
		return true
	case cpre == "":
		return false
	default:
		return lpre > cpre
	}
}

type githubRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
	} `json:"assets"`
}

func (r githubRelease) assetURL(name string) (string, bool) {
	for _, a := range r.Assets {
		if a.Name == name && a.BrowserDownloadURL != "" {
			return a.BrowserDownloadURL, true
		}
	}
	return "", false
}

var errNoCoreRelease = errors.New("the repository has no published release")

func coreNotFound(format string, args ...any) error {
	return &uiUpgradeError{status: http.StatusNotFound, code: codeResourceNotFound, err: fmt.Errorf(format, args...)}
}

// coreUpgrader holds the pieces tests replace.
type coreUpgrader struct {
	client      *http.Client
	apiBase     string
	repo        string
	current     string
	target      coreBuildTarget
	executable  string
	smokeTest   func(ctx context.Context, binary string) error
	userAgent   string
	maxDownload int64
}

func (u *coreUpgrader) releaseSource() string {
	return defaultGitHubReleasesBase + "/" + u.repo + "/releases/latest"
}

func (u *coreUpgrader) latestRelease(ctx context.Context) (githubRelease, error) {
	var rel githubRelease
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.apiBase+"/repos/"+u.repo+"/releases/latest", nil)
	if err != nil {
		return rel, downloadError("build request: %v", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", u.userAgent)
	resp, err := u.client.Do(req)
	if err != nil {
		return rel, downloadError("query latest release: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return rel, coreNotFound("%s: %v", u.repo, errNoCoreRelease)
	}
	if resp.StatusCode != http.StatusOK {
		return rel, downloadError("query latest release: unexpected status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, coreMaxReleaseJSONBytes))
	if err != nil {
		return rel, downloadError("query latest release: %v", err)
	}
	if err := json.Unmarshal(body, &rel); err != nil || rel.TagName == "" {
		return rel, downloadError("query latest release: malformed response")
	}
	return rel, nil
}

// pickAsset returns the best asset of rel for this machine.
func (u *coreUpgrader) pickAsset(rel githubRelease) (string, string, error) {
	candidates := coreAssetCandidates(u.target)
	for _, name := range candidates {
		if url, ok := rel.assetURL(name); ok {
			return name, url, nil
		}
	}
	if len(candidates) == 0 {
		return "", "", coreNotFound("no release asset is built for %s/%s", u.target.GOOS, u.target.GOARCH)
	}
	return "", "", coreNotFound("release %s has no asset for this machine (looked for %s)", rel.TagName, strings.Join(candidates, ", "))
}

func (u *coreUpgrader) check(ctx context.Context) (CoreUpgradeCheck, error) {
	rel, err := u.latestRelease(ctx)
	if err != nil {
		return CoreUpgradeCheck{}, err
	}
	asset, _, err := u.pickAsset(rel)
	if err != nil {
		return CoreUpgradeCheck{}, err
	}
	return CoreUpgradeCheck{
		Current:         u.current,
		Latest:          rel.TagName,
		Asset:           asset,
		UpdateAvailable: coreUpdateAvailable(u.current, rel.TagName),
		Source:          u.releaseSource(),
	}, nil
}

func (u *coreUpgrader) download(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, downloadError("build request: %v", err)
	}
	req.Header.Set("User-Agent", u.userAgent)
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, downloadError("download: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, downloadError("download %s: unexpected status %s", path.Base(url), resp.Status)
	}
	if resp.ContentLength > limit {
		return nil, downloadError("download %s: %d bytes exceeds the %d byte limit", path.Base(url), resp.ContentLength, limit)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, downloadError("download %s: %v", path.Base(url), err)
	}
	if int64(len(data)) > limit {
		return nil, downloadError("download %s: exceeds the %d byte limit", path.Base(url), limit)
	}
	return data, nil
}

// upgrade downloads, verifies and installs the new binary as <exe>.new,
// smoke-tests it and swaps it in. The running binary stays in place until the
// final rename, and is kept as <exe>.bak.
func (u *coreUpgrader) upgrade(ctx context.Context) (CoreUpgradeAccepted, error) {
	rel, err := u.latestRelease(ctx)
	if err != nil {
		return CoreUpgradeAccepted{}, err
	}
	asset, url, err := u.pickAsset(rel)
	if err != nil {
		return CoreUpgradeAccepted{}, err
	}
	limit := u.maxDownload
	if limit <= 0 {
		limit = coreMaxDownloadBytes
	}
	archive, err := u.download(ctx, url, limit)
	if err != nil {
		return CoreUpgradeAccepted{}, err
	}
	if digestURL, ok := rel.assetURL(asset + ".dgst"); ok {
		digest, err := u.download(ctx, digestURL, coreMaxDigestBytes)
		if err != nil {
			return CoreUpgradeAccepted{}, err
		}
		if err := verifyCoreDigest(archive, digest); err != nil {
			return CoreUpgradeAccepted{}, err
		}
	}
	binary, err := extractCoreBinary(archive, coreBinaryName(asset))
	if err != nil {
		return CoreUpgradeAccepted{}, err
	}
	if err := installCoreBinary(ctx, u.executable, binary, u.smokeTest, nil, nil); err != nil {
		return CoreUpgradeAccepted{}, err
	}
	return CoreUpgradeAccepted{From: u.current, To: rel.TagName, Asset: asset}, nil
}

// verifyCoreDigest checks archive against the sha256 line of a release.yml
// .dgst file ("<hex>  <file>  sha256"). A digest file without a sha256 line
// is a bad release.
func verifyCoreDigest(archive, digest []byte) error {
	scanner := bufio.NewScanner(bytes.NewReader(digest))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[len(fields)-1] != "sha256" {
			continue
		}
		want := strings.ToLower(fields[0])
		sum := sha256.Sum256(archive)
		if got := hex.EncodeToString(sum[:]); got != want {
			return archiveError("sha256 mismatch: release lists %s, download is %s", want, got)
		}
		return nil
	}
	return archiveError("checksum file has no sha256 line")
}

// extractCoreBinary returns the dae binary from a release zip: the entry
// named binaryName (dae-<friendly>), or a plain "dae" entry.
func extractCoreBinary(archive []byte, binaryName string) ([]byte, error) {
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, archiveError("not a zip archive: %v", err)
	}
	var match *zip.File
	for _, f := range reader.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := path.Base(strings.ReplaceAll(f.Name, "\\", "/"))
		if base == binaryName || (base == "dae" && match == nil) {
			match = f
			if base == binaryName {
				break
			}
		}
	}
	if match == nil {
		return nil, archiveError("archive has no %s binary", binaryName)
	}
	if !match.Mode().IsRegular() {
		return nil, archiveError("%s is not a regular file", match.Name)
	}
	if match.UncompressedSize64 > coreMaxBinaryBytes {
		return nil, archiveError("%s expands beyond %d bytes", match.Name, coreMaxBinaryBytes)
	}
	src, err := match.Open()
	if err != nil {
		return nil, archiveError("open %s: %v", match.Name, err)
	}
	defer func() { _ = src.Close() }()
	data, err := io.ReadAll(io.LimitReader(src, coreMaxBinaryBytes+1))
	if err != nil {
		return nil, archiveError("extract %s: %v", match.Name, err)
	}
	if len(data) > coreMaxBinaryBytes {
		return nil, archiveError("%s expands beyond %d bytes", match.Name, coreMaxBinaryBytes)
	}
	if len(data) < 4 || !bytes.Equal(data[:4], []byte("\x7fELF")) {
		return nil, archiveError("%s is not an ELF executable", match.Name)
	}
	return data, nil
}

// installCoreBinary writes binary as <exe>.new, smoke-tests it, keeps the
// current executable as <exe>.bak and renames the new one over exe. Any
// failure removes <exe>.new and leaves exe untouched.
func installCoreBinary(ctx context.Context, exe string, binary []byte, smoke func(context.Context, string) error, rename func(string, string) error, link func(string, string) error) error {
	if rename == nil {
		rename = os.Rename
	}
	if link == nil {
		link = os.Link
	}
	newPath := exe + coreNewSuffix
	backup := exe + coreBackupSuffix
	_ = os.Remove(newPath)
	if err := os.WriteFile(newPath, binary, 0o755); err != nil {
		_ = os.Remove(newPath)
		return installError("write %s: %v", newPath, err)
	}
	installed := false
	defer func() {
		if !installed {
			_ = os.Remove(newPath)
		}
	}()
	// WriteFile honours the umask; the binary must be executable.
	if err := os.Chmod(newPath, 0o755); err != nil {
		return installError("chmod %s: %v", newPath, err)
	}
	if smoke != nil {
		smokeCtx, cancel := context.WithTimeout(ctx, coreSmokeTestTimeout)
		err := smoke(smokeCtx, newPath)
		cancel()
		if err != nil {
			return archiveError("smoke test of the new binary failed: %v", err)
		}
	}
	// Keep the current binary as .bak. A hard link costs no space and leaves
	// exe in place, so there is never a moment without an executable; copy
	// when the filesystem refuses links.
	if err := os.Remove(backup); err != nil && !os.IsNotExist(err) {
		return installError("remove old backup: %v", err)
	}
	if err := link(exe, backup); err != nil {
		if err := copyFile(exe, backup); err != nil {
			_ = os.Remove(backup)
			return installError("back up %s: %v", exe, err)
		}
	}
	if err := rename(newPath, exe); err != nil {
		// exe was never touched: the rename either happened or it did not.
		return installError("replace %s: %v", exe, err)
	}
	installed = true
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// runCoreSmokeTest runs "<binary> --version" and requires a clean exit.
func runCoreSmokeTest(ctx context.Context, binary string) error {
	cmd := exec.CommandContext(ctx, binary, "--version")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if msg != "" {
			return fmt.Errorf("%v: %s", err, msg)
		}
		return err
	}
	return nil
}

// coreExecutable resolves the running binary through symlinks, so the new
// binary replaces the file and not a link to it.
func coreExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe, nil
}

// defaultCoreRestart asks the process to stop the way an operator's SIGTERM
// would, so the normal graceful shutdown runs and the service manager (procd
// respawn, systemd Restart=) starts the new binary.
func defaultCoreRestart() {
	if p, err := os.FindProcess(os.Getpid()); err == nil {
		_ = p.Signal(syscall.SIGTERM)
	}
}

func (s *Server) coreUpgradeRepo() string {
	return s.cfg.CoreUpdateRepo
}

func (s *Server) coreUpgradeAvailable() bool {
	if s.coreUpgradeRepo() == "" {
		return false
	}
	if runtime.GOOS != "linux" && (s.coreTest == nil || s.coreTest.target == nil) {
		return false
	}
	exe, err := s.coreExecutablePath()
	if err != nil {
		return false
	}
	return coreExecutableWritable(exe)
}

// coreTestHooks replaces the machine-specific parts of the core upgrade in
// tests: the executable, the build target, GitHub and the smoke test.
type coreTestHooks struct {
	executable string
	target     *coreBuildTarget
	apiBase    string
	smoke      func(ctx context.Context, binary string) error
}

func (s *Server) coreExecutablePath() (string, error) {
	if s.coreTest != nil && s.coreTest.executable != "" {
		return s.coreTest.executable, nil
	}
	return coreExecutable()
}

func (s *Server) newCoreUpgrader(exe string) *coreUpgrader {
	target := currentBuildTarget()
	apiBase := defaultGitHubAPIBase
	smoke := runCoreSmokeTest
	if h := s.coreTest; h != nil {
		if h.target != nil {
			target = *h.target
		}
		if h.apiBase != "" {
			apiBase = h.apiBase
		}
		if h.smoke != nil {
			smoke = h.smoke
		}
	}
	version := s.cfg.EngineVersion
	if version == "" {
		version = "unknown"
	}
	return &coreUpgrader{
		client:     s.upgradeHTTPClient(),
		apiBase:    strings.TrimSuffix(apiBase, "/"),
		repo:       s.coreUpgradeRepo(),
		current:    s.cfg.EngineVersion,
		target:     target,
		executable: exe,
		smokeTest:  smoke,
		userAgent:  "dae/" + version,
	}
}

func writeUpgradeFailure(w http.ResponseWriter, requestID, prefix string, err error) {
	var upgradeErr *uiUpgradeError
	if !errors.As(err, &upgradeErr) {
		upgradeErr = &uiUpgradeError{status: http.StatusInternalServerError, code: codeInternalError, err: err}
	}
	writeError(w, requestID, upgradeErr.status, upgradeErr.code, prefix+err.Error())
}

func (s *Server) handleCoreUpgrade(w http.ResponseWriter, r *http.Request) {
	requestID := requestIDFromContext(r.Context())
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		writeMethodNotAllowed(w, requestID, "GET, HEAD, POST")
		return
	}
	if s.coreUpgradeRepo() == "" {
		writeError(w, requestID, http.StatusConflict, codeStateConflict, "api.core_update_repo is empty")
		return
	}
	exe, exeErr := s.coreExecutablePath()

	if r.Method != http.MethodPost {
		ctx, cancel := context.WithTimeout(r.Context(), coreCheckTimeout)
		defer cancel()
		result, err := s.newCoreUpgrader(exe).check(ctx)
		if err != nil {
			writeUpgradeFailure(w, requestID, "core update check failed: ", err)
			return
		}
		writeJSON(w, http.StatusOK, result)
		return
	}

	// POST: the body is ignored; the source is configuration only.
	if runtime.GOOS != "linux" && (s.coreTest == nil || s.coreTest.target == nil) {
		writeError(w, requestID, http.StatusConflict, codeStateConflict, "core upgrade is only supported on linux")
		return
	}
	if exeErr != nil {
		writeError(w, requestID, http.StatusConflict, codeStateConflict, "cannot locate the running executable: "+exeErr.Error())
		return
	}
	if !s.coreUpgradeMu.TryLock() {
		writeError(w, requestID, http.StatusConflict, codeStateConflict, "a core upgrade is already running")
		return
	}
	upgrader := s.newCoreUpgrader(exe)
	fields := logrus.Fields{"repo": upgrader.repo, "executable": exe}
	if s.log != nil {
		s.log.WithFields(fields).Infoln("Native API core: upgrade started")
	}
	ctx, cancel := context.WithTimeout(context.Background(), coreUpgradeTimeout)
	accepted, err := upgrader.upgrade(ctx)
	cancel()
	if err != nil {
		s.coreUpgradeMu.Unlock()
		if s.log != nil {
			s.log.WithFields(fields).Warnln("Native API core: upgrade failed:", err)
		}
		writeUpgradeFailure(w, requestID, "core upgrade failed: ", err)
		return
	}
	if s.log != nil {
		s.log.WithFields(fields).WithFields(logrus.Fields{"from": accepted.From, "to": accepted.To, "asset": accepted.Asset}).
			Infoln("Native API core: new binary installed; restarting")
	}
	writeJSON(w, http.StatusAccepted, accepted)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	restart := s.cfg.CoreRestart
	if restart == nil {
		restart = defaultCoreRestart
	}
	// The lock stays held: the process is about to stop, and a second
	// upgrade must not race the restart.
	time.AfterFunc(coreRestartDelay, restart)
}
