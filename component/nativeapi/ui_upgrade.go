/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package nativeapi

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

// DefaultUIUpdateURL is the archive the dashboard upgrades from when
// api.ui_update_url is left at its default.
const DefaultUIUpdateURL = "https://github.com/qaz69s/zashboard/releases/latest/download/dist-no-fonts.zip"

const (
	uiUpgradeTimeout          = 120 * time.Second
	uiUpgradeMaxDownloadBytes = 64 << 20
	uiUpgradeMaxExtractBytes  = 256 << 20
	uiUpgradeMaxFiles         = 20000
	uiUpgradeBackupSuffix     = ".bak"
)

const (
	codeUpstreamUnavailable = "upstream_unavailable"
	codeInvalidArchive      = "invalid_archive"
	codeInternalError       = "internal_error"
)

// UIUpgradeResult is the 200 body of POST /api/v1/ui/upgrade.
type UIUpgradeResult struct {
	UIDir      string `json:"ui_dir"`
	Source     string `json:"source"`
	UpgradedAt string `json:"upgraded_at"`
	Bytes      int64  `json:"bytes"`
	// Verified is true when the archive matched the sha256 in the
	// <source>.dgst published next to it.
	Verified bool `json:"verified"`
}

// uiUpgradeError classifies a failed upgrade into the status it answers.
type uiUpgradeError struct {
	status int
	code   string
	err    error
}

func (e *uiUpgradeError) Error() string { return e.err.Error() }
func (e *uiUpgradeError) Unwrap() error { return e.err }

func downloadError(format string, args ...any) error {
	return &uiUpgradeError{status: http.StatusBadGateway, code: codeUpstreamUnavailable, err: fmt.Errorf(format, args...)}
}

func archiveError(format string, args ...any) error {
	return &uiUpgradeError{status: http.StatusUnprocessableEntity, code: codeInvalidArchive, err: fmt.Errorf(format, args...)}
}

func installError(format string, args ...any) error {
	return &uiUpgradeError{status: http.StatusInternalServerError, code: codeInternalError, err: fmt.Errorf(format, args...)}
}

// uiUpgradeAvailable reports whether POST /api/v1/ui/upgrade can run: a UI
// directory and an update URL are configured, and the directory's parent
// exists, since the new tree is extracted next to it and renamed into place.
func (s *Server) uiUpgradeAvailable() bool {
	if s.uiRoot == "" || s.cfg.UIUpdateURL == "" {
		return false
	}
	info, err := os.Stat(filepath.Dir(s.uiRoot))
	return err == nil && info.IsDir()
}

func (s *Server) handleUIUpgrade(w http.ResponseWriter, r *http.Request) {
	requestID := requestIDFromContext(r.Context())
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, requestID, "POST")
		return
	}
	// The body is ignored on purpose: the source is configuration, never a
	// value a caller can choose.
	if !s.hasUI() {
		writeError(w, requestID, http.StatusConflict, codeStateConflict, "api.ui is not configured")
		return
	}
	if s.cfg.UIUpdateURL == "" {
		writeError(w, requestID, http.StatusConflict, codeStateConflict, "api.ui_update_url is empty")
		return
	}
	if !s.uiUpgradeMu.TryLock() {
		writeError(w, requestID, http.StatusConflict, codeStateConflict, "a UI upgrade is already running")
		return
	}
	defer s.uiUpgradeMu.Unlock()

	if s.log != nil {
		s.log.WithFields(logrus.Fields{"source": s.cfg.UIUpdateURL, "ui_dir": s.uiRoot}).Infoln("Native API UI: upgrade started")
	}
	ctx, cancel := context.WithTimeout(context.Background(), uiUpgradeTimeout)
	defer cancel()
	result, err := upgradeUI(ctx, s.upgradeHTTPClient(), s.cfg.UIUpdateURL, s.uiRoot, s.cfg.EngineVersion)
	if err != nil {
		var upgradeErr *uiUpgradeError
		if !errors.As(err, &upgradeErr) {
			upgradeErr = &uiUpgradeError{status: http.StatusInternalServerError, code: codeInternalError, err: err}
		}
		if s.log != nil {
			s.log.WithFields(logrus.Fields{"source": s.cfg.UIUpdateURL, "ui_dir": s.uiRoot}).Warnln("Native API UI: upgrade failed:", err)
		}
		writeError(w, requestID, upgradeErr.status, upgradeErr.code, "UI upgrade failed: "+err.Error())
		return
	}
	if s.log != nil {
		fields := logrus.Fields{"source": result.Source, "ui_dir": result.UIDir, "bytes": result.Bytes, "verified": result.Verified}
		if result.Verified {
			s.log.WithFields(fields).Infoln("Native API UI: upgraded")
		} else {
			s.log.WithFields(fields).Warnln("Native API UI: upgraded without a checksum (no .dgst beside the archive)")
		}
	}
	writeJSON(w, http.StatusOK, result)
}

// upgradeHTTPClient is the client UI and core upgrades download with.
func (s *Server) upgradeHTTPClient() *http.Client {
	if s.cfg.UpgradeHTTPClient != nil {
		if client := s.cfg.UpgradeHTTPClient(); client != nil {
			return client
		}
	}
	return &http.Client{Timeout: uiUpgradeTimeout}
}

// upgradeUI downloads source, extracts it next to uiDir and swaps it in.
func upgradeUI(ctx context.Context, client *http.Client, source, uiDir, version string) (UIUpgradeResult, error) {
	archive, err := downloadUIArchive(ctx, client, source, version)
	if err != nil {
		return UIUpgradeResult{}, err
	}
	verified, err := verifyUIArchiveDigest(ctx, client, source, version, archive)
	if err != nil {
		return UIUpgradeResult{}, err
	}
	staging, err := os.MkdirTemp(filepath.Dir(uiDir), "."+filepath.Base(uiDir)+".upgrade-")
	if err != nil {
		return UIUpgradeResult{}, installError("create staging directory: %v", err)
	}
	staged := false
	defer func() {
		if !staged {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, 0o755); err != nil {
		return UIUpgradeResult{}, installError("chmod staging directory: %v", err)
	}
	if err := extractUIArchive(archive, staging); err != nil {
		return UIUpgradeResult{}, err
	}
	if err := swapUIDir(staging, uiDir); err != nil {
		return UIUpgradeResult{}, err
	}
	staged = true
	return UIUpgradeResult{
		UIDir:      uiDir,
		Source:     source,
		UpgradedAt: time.Now().UTC().Format(time.RFC3339),
		Bytes:      int64(len(archive)),
		Verified:   verified,
	}, nil
}

// verifyUIArchiveDigest checks archive against <source>.dgst, the release.yml
// digest format ("<hex>  <file>  sha256") the dashboard's releases publish
// beside each zip. A source without one (404, such as a mirror or a custom
// build) is installed unverified; a digest that disagrees refuses the archive
// and leaves the installed UI in place.
func verifyUIArchiveDigest(ctx context.Context, client *http.Client, source, version string, archive []byte) (bool, error) {
	u, err := url.Parse(source)
	if err != nil {
		return false, downloadError("digest url: %v", err)
	}
	u.Path += ".dgst"
	if u.RawPath != "" {
		u.RawPath += ".dgst"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, downloadError("build digest request: %v", err)
	}
	if version == "" {
		version = "unknown"
	}
	req.Header.Set("User-Agent", "dae/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return false, downloadError("download digest: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return false, nil
	default:
		return false, downloadError("download digest: unexpected status %s", resp.Status)
	}
	digest, err := io.ReadAll(io.LimitReader(resp.Body, coreMaxDigestBytes+1))
	if err != nil {
		return false, downloadError("download digest: %v", err)
	}
	if len(digest) > coreMaxDigestBytes {
		return false, archiveError("digest file exceeds %d bytes", coreMaxDigestBytes)
	}
	if err := verifyCoreDigest(archive, digest); err != nil {
		return false, err
	}
	return true, nil
}

func downloadUIArchive(ctx context.Context, client *http.Client, source, version string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, downloadError("build request: %v", err)
	}
	if version == "" {
		version = "unknown"
	}
	req.Header.Set("User-Agent", "dae/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, downloadError("download: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, downloadError("download: unexpected status %s", resp.Status)
	}
	if resp.ContentLength > uiUpgradeMaxDownloadBytes {
		return nil, downloadError("download: archive is %d bytes, the limit is %d", resp.ContentLength, uiUpgradeMaxDownloadBytes)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, uiUpgradeMaxDownloadBytes+1))
	if err != nil {
		return nil, downloadError("download: %v", err)
	}
	if len(data) > uiUpgradeMaxDownloadBytes {
		return nil, downloadError("download: archive exceeds %d bytes", uiUpgradeMaxDownloadBytes)
	}
	return data, nil
}

// uiArchivePrefix finds where the frontend sits in the archive: at the root,
// or under a single top-level directory (zashboard ships dist/). Entries
// macOS adds (__MACOSX/) do not count as a second directory.
func uiArchivePrefix(files []*zip.File) (string, error) {
	tops := map[string]struct{}{}
	names := make(map[string]struct{}, len(files))
	rootFile := false
	for _, f := range files {
		name := strings.TrimPrefix(f.Name, "./")
		names[name] = struct{}{}
		if name == "index.html" {
			return "", nil
		}
		top, _, nested := strings.Cut(name, "/")
		switch {
		case top == "" || top == "__MACOSX":
		case nested:
			tops[top] = struct{}{}
		case !f.FileInfo().IsDir():
			rootFile = true
		}
	}
	if len(tops) == 1 && !rootFile {
		for top := range tops {
			if _, ok := names[top+"/index.html"]; ok {
				return top + "/", nil
			}
		}
	}
	return "", archiveError("archive has no index.html at its root or under a single top-level directory")
}

// extractUIArchive writes the frontend in data into dest, which must exist and
// be empty. It rejects entries that escape dest, symlinks and special files,
// and caps the number of files and the extracted size.
func extractUIArchive(data []byte, dest string) error {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return archiveError("not a zip archive: %v", err)
	}
	prefix, err := uiArchivePrefix(reader.File)
	if err != nil {
		return err
	}
	var written int64
	files := 0
	for _, f := range reader.File {
		name := strings.TrimPrefix(f.Name, "./")
		if strings.Contains(name, "\\") {
			return archiveError("entry %q uses a backslash path", f.Name)
		}
		if prefix != "" {
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			name = strings.TrimPrefix(name, prefix)
		}
		isDir := f.FileInfo().IsDir() || strings.HasSuffix(name, "/")
		name = strings.TrimSuffix(name, "/")
		if name == "" {
			continue
		}
		if path.IsAbs(name) || !filepath.IsLocal(filepath.FromSlash(name)) || path.Clean(name) != name {
			return archiveError("entry %q escapes the UI directory", f.Name)
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return archiveError("entry %q is a symlink", f.Name)
		}
		if !isDir && !mode.IsRegular() {
			return archiveError("entry %q is not a regular file", f.Name)
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		if isDir {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return installError("create %q: %v", name, err)
			}
			continue
		}
		files++
		if files > uiUpgradeMaxFiles {
			return archiveError("archive has more than %d files", uiUpgradeMaxFiles)
		}
		if f.UncompressedSize64 > uint64(uiUpgradeMaxExtractBytes-written) {
			return archiveError("archive expands beyond %d bytes", uiUpgradeMaxExtractBytes)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return installError("create %q: %v", path.Dir(name), err)
		}
		n, err := extractUIFile(f, target, uiUpgradeMaxExtractBytes-written)
		written += n
		if err != nil {
			return err
		}
	}
	info, err := os.Lstat(filepath.Join(dest, "index.html"))
	if err != nil || !info.Mode().IsRegular() {
		return archiveError("archive has no index.html")
	}
	return nil
}

func extractUIFile(f *zip.File, target string, budget int64) (int64, error) {
	src, err := f.Open()
	if err != nil {
		return 0, archiveError("open %q: %v", f.Name, err)
	}
	defer func() { _ = src.Close() }()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return 0, archiveError("create %q: %v", f.Name, err)
	}
	n, copyErr := io.Copy(out, io.LimitReader(src, budget+1))
	closeErr := out.Close()
	if copyErr != nil {
		return n, archiveError("extract %q: %v", f.Name, copyErr)
	}
	if n > budget {
		return n, archiveError("archive expands beyond %d bytes", uiUpgradeMaxExtractBytes)
	}
	if closeErr != nil {
		return n, installError("write %q: %v", f.Name, closeErr)
	}
	return n, nil
}

// swapUIDir puts staging at uiDir, keeping the previous tree as <uiDir>.bak.
// A failure after the old tree moved aside puts it back.
func swapUIDir(staging, uiDir string) error {
	backup := uiDir + uiUpgradeBackupSuffix
	if err := os.RemoveAll(backup); err != nil {
		return installError("remove old backup: %v", err)
	}
	hadOld := false
	if _, err := os.Lstat(uiDir); err == nil {
		if err := renameDir(uiDir, backup); err != nil {
			return installError("move current UI aside: %v", err)
		}
		hadOld = true
	} else if !os.IsNotExist(err) {
		return installError("inspect current UI: %v", err)
	}
	if err := renameDir(staging, uiDir); err != nil {
		if hadOld {
			if rbErr := renameDir(backup, uiDir); rbErr != nil {
				return installError("install new UI: %v; rollback failed: %v", err, rbErr)
			}
		}
		return installError("install new UI: %v", err)
	}
	return nil
}

// renameDir is os.Rename, replaceable in tests to exercise the rollback.
var renameDir = os.Rename
