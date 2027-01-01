/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package nativeapi

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type zipEntry struct {
	name string
	body string
	mode fs.FileMode
}

func buildZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		header := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
			if strings.HasSuffix(e.name, "/") {
				mode = fs.ModeDir | 0o755
			}
		}
		header.SetMode(mode)
		w, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func upgradeStatus(err error) int {
	var upgradeErr *uiUpgradeError
	if errors.As(err, &upgradeErr) {
		return upgradeErr.status
	}
	return 0
}

func TestExtractUIArchiveDistPrefix(t *testing.T) {
	dest := t.TempDir()
	data := buildZip(t,
		zipEntry{name: "dist/"},
		zipEntry{name: "dist/index.html", body: "new"},
		zipEntry{name: "dist/assets/app.js", body: "js"},
	)
	if err := extractUIArchive(data, dest); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dest, "index.html")); got != "new" {
		t.Fatalf("index.html = %q", got)
	}
	if got := readFile(t, filepath.Join(dest, "assets", "app.js")); got != "js" {
		t.Fatalf("assets/app.js = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dest, "dist")); !os.IsNotExist(err) {
		t.Fatalf("dist/ prefix was not stripped: %v", err)
	}
}

func TestExtractUIArchiveAnySingleTopLevelDir(t *testing.T) {
	dest := t.TempDir()
	data := buildZip(t,
		zipEntry{name: "zashboard-no-fonts/index.html", body: "nf"},
		zipEntry{name: "zashboard-no-fonts/assets/a.css", body: "css"},
		zipEntry{name: "__MACOSX/zashboard-no-fonts/._index.html", body: "junk"},
	)
	if err := extractUIArchive(data, dest); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dest, "index.html")); got != "nf" {
		t.Fatalf("index.html = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dest, "__MACOSX")); !os.IsNotExist(err) {
		t.Fatalf("__MACOSX entries were extracted: %v", err)
	}
}

func TestExtractUIArchiveFlat(t *testing.T) {
	dest := t.TempDir()
	data := buildZip(t,
		zipEntry{name: "index.html", body: "flat"},
		zipEntry{name: "assets/app.js", body: "js"},
	)
	if err := extractUIArchive(data, dest); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dest, "index.html")); got != "flat" {
		t.Fatalf("index.html = %q", got)
	}
}

func TestExtractUIArchiveRejects(t *testing.T) {
	cases := map[string][]byte{
		"zip slip": buildZip(t,
			zipEntry{name: "index.html", body: "x"},
			zipEntry{name: "../evil.txt", body: "x"},
		),
		"zip slip under prefix": buildZip(t,
			zipEntry{name: "dist/index.html", body: "x"},
			zipEntry{name: "dist/../../evil.txt", body: "x"},
		),
		"absolute": buildZip(t,
			zipEntry{name: "index.html", body: "x"},
			zipEntry{name: "/etc/evil", body: "x"},
		),
		"symlink": buildZip(t,
			zipEntry{name: "index.html", body: "x"},
			zipEntry{name: "link", body: "/etc/passwd", mode: fs.ModeSymlink | 0o777},
		),
		"missing index": buildZip(t,
			zipEntry{name: "dist/app.js", body: "x"},
		),
		"two top-level dirs": buildZip(t,
			zipEntry{name: "a/index.html", body: "x"},
			zipEntry{name: "b/index.html", body: "x"},
		),
		"not a zip": []byte("definitely not a zip"),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "out")
			if err := os.Mkdir(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			err := extractUIArchive(data, dest)
			if err == nil {
				t.Fatal("extract succeeded")
			}
			if status := upgradeStatus(err); status != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d (%v), want 422", status, err)
			}
			if _, err := os.Stat(filepath.Join(parent, "evil.txt")); !os.IsNotExist(err) {
				t.Fatal("zip slip wrote outside the destination")
			}
		})
	}
}

func TestSwapUIDirRollsBack(t *testing.T) {
	parent := t.TempDir()
	uiDir := filepath.Join(parent, "zashboard")
	writeUIFile(t, uiDir, "index.html", "old")
	staging := filepath.Join(parent, "staging")
	writeUIFile(t, staging, "index.html", "new")

	original := renameDir
	t.Cleanup(func() { renameDir = original })
	renameDir = func(from, to string) error {
		if from == staging {
			return errors.New("injected failure")
		}
		return original(from, to)
	}
	if err := swapUIDir(staging, uiDir); err == nil {
		t.Fatal("swap succeeded")
	}
	if got := readFile(t, filepath.Join(uiDir, "index.html")); got != "old" {
		t.Fatalf("after rollback index.html = %q", got)
	}
	if _, err := os.Stat(uiDir + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("backup left behind after rollback: %v", err)
	}
}

func newUIUpgradeServer(t *testing.T, archive []byte, status int) (*Server, string, *httptest.Server) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/dist.zip", http.StatusFound)
			return
		}
		if strings.HasSuffix(r.URL.Path, ".dgst") {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write(archive)
	}))
	t.Cleanup(upstream.Close)
	parent := t.TempDir()
	uiDir := filepath.Join(parent, "zashboard")
	writeUIFile(t, uiDir, "index.html", "old")
	server := newTestServer(t, Config{
		Secret:      "operator-token-123456",
		UI:          uiDir,
		UIUpdateURL: upstream.URL + "/redirect",
	}, fakeRuntimeProvider{runtime: testRuntime()})
	return server, uiDir, upstream
}

var testAuth = map[string]string{"Authorization": "Bearer operator-token-123456"}

func TestUIUpgradeEndpoint(t *testing.T) {
	archive := buildZip(t,
		zipEntry{name: "dist/index.html", body: "new"},
		zipEntry{name: "dist/assets/app.js", body: "js"},
	)
	server, uiDir, upstream := newUIUpgradeServer(t, archive, http.StatusOK)

	if rec := doRequest(server, http.MethodPost, "/api/v1/ui/upgrade", "127.0.0.1:1234", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", rec.Code)
	}
	if rec := doRequest(server, http.MethodGet, "/api/v1/ui/upgrade", "127.0.0.1:1234", testAuth); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", rec.Code)
	}

	rec := doRequest(server, http.MethodPost, "/api/v1/ui/upgrade", "127.0.0.1:1234", testAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := decodeJSON(t, rec)
	if body["ui_dir"] != uiDir || body["source"] != upstream.URL+"/redirect" {
		t.Fatalf("body = %v", body)
	}
	if got, ok := body["bytes"].(float64); !ok || int(got) != len(archive) {
		t.Fatalf("bytes = %v, want %d", body["bytes"], len(archive))
	}
	if _, err := time.Parse(time.RFC3339, body["upgraded_at"].(string)); err != nil {
		t.Fatalf("upgraded_at = %v", body["upgraded_at"])
	}
	if got := readFile(t, filepath.Join(uiDir, "index.html")); got != "new" {
		t.Fatalf("index.html = %q", got)
	}
	if got := readFile(t, filepath.Join(uiDir+".bak", "index.html")); got != "old" {
		t.Fatalf("backup index.html = %q", got)
	}
	// The served UI is the new one.
	if page := doRequest(server, http.MethodGet, "/ui/", "127.0.0.1:1234", nil); !strings.Contains(page.Body.String(), "new") {
		t.Fatalf("served UI = %q", page.Body.String())
	}
	// No staging directory is left next to the UI.
	entries, _ := os.ReadDir(filepath.Dir(uiDir))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".upgrade-") {
			t.Fatalf("staging directory left behind: %s", e.Name())
		}
	}

	caps := decodeJSON(t, doRequest(server, http.MethodGet, "/api/v1/capabilities", "127.0.0.1:1234", testAuth))
	resource := caps["resources"].(map[string]any)["ui_upgrade"].(map[string]any)
	if resource["available"] != true || resource["source"] != upstream.URL+"/redirect" {
		t.Fatalf("capabilities ui_upgrade = %v", resource)
	}
	full := decodeJSON(t, doRequest(server, http.MethodGet, "/api", "127.0.0.1:1234", testAuth))
	if full["links"].(map[string]any)["ui_upgrade"] != "/api/v1/ui/upgrade" {
		t.Fatalf("discovery links = %v", full["links"])
	}
}

func TestUIUpgradeEndpointFailures(t *testing.T) {
	t.Run("download failure", func(t *testing.T) {
		server, uiDir, _ := newUIUpgradeServer(t, nil, http.StatusNotFound)
		rec := doRequest(server, http.MethodPost, "/api/v1/ui/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		if got := readFile(t, filepath.Join(uiDir, "index.html")); got != "old" {
			t.Fatalf("index.html = %q", got)
		}
	})
	t.Run("bad archive", func(t *testing.T) {
		server, uiDir, _ := newUIUpgradeServer(t, buildZip(t, zipEntry{name: "dist/app.js", body: "x"}), http.StatusOK)
		rec := doRequest(server, http.MethodPost, "/api/v1/ui/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		if errorCode(t, rec) != codeInvalidArchive {
			t.Fatalf("code = %s", errorCode(t, rec))
		}
		if got := readFile(t, filepath.Join(uiDir, "index.html")); got != "old" {
			t.Fatalf("index.html = %q", got)
		}
		entries, _ := os.ReadDir(filepath.Dir(uiDir))
		if len(entries) != 1 {
			t.Fatalf("leftovers next to the UI: %v", entries)
		}
	})
	t.Run("ui not configured", func(t *testing.T) {
		server := newTestServer(t, Config{Secret: "operator-token-123456", UIUpdateURL: "https://example.invalid/dist.zip"}, fakeRuntimeProvider{runtime: testRuntime()})
		rec := doRequest(server, http.MethodPost, "/api/v1/ui/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusConflict || errorCode(t, rec) != codeStateConflict {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		caps := decodeJSON(t, doRequest(server, http.MethodGet, "/api/v1/capabilities", "127.0.0.1:1234", testAuth))
		if caps["resources"].(map[string]any)["ui_upgrade"].(map[string]any)["available"] != false {
			t.Fatal("ui_upgrade advertised without ui")
		}
	})
	t.Run("concurrent upgrade", func(t *testing.T) {
		server, _, _ := newUIUpgradeServer(t, nil, http.StatusOK)
		server.uiUpgradeMu.Lock()
		defer server.uiUpgradeMu.Unlock()
		rec := doRequest(server, http.MethodPost, "/api/v1/ui/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
	})
}

func TestVerifyUIArchiveDigest(t *testing.T) {
	archive := []byte("zip bytes")
	sum := sha256.Sum256(archive)
	good := hex.EncodeToString(sum[:]) + "  dist.zip  sha256\n"
	for _, tc := range []struct {
		name         string
		status       int
		body         string
		wantVerified bool
		wantErr      bool
	}{
		{"match", http.StatusOK, good, true, false},
		{"mismatch", http.StatusOK, strings.Repeat("0", 64) + "  dist.zip  sha256\n", false, true},
		{"no sha256 line", http.StatusOK, "garbage\n", false, true},
		{"absent", http.StatusNotFound, "", false, false},
		{"server error", http.StatusInternalServerError, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/releases/latest/download/dist.zip.dgst" {
					t.Errorf("digest fetched from %q", r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer upstream.Close()
			verified, err := verifyUIArchiveDigest(context.Background(), upstream.Client(), upstream.URL+"/releases/latest/download/dist.zip", "test", archive)
			if (err != nil) != tc.wantErr || verified != tc.wantVerified {
				t.Fatalf("verified=%v err=%v, want verified=%v err=%v", verified, err, tc.wantVerified, tc.wantErr)
			}
		})
	}
}
