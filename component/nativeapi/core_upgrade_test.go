/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package nativeapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCoreFriendlyNamesMatchInstallJSON(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "install", "friendly-filenames.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]struct {
		FriendlyName string `json:"friendlyName"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	for key, entry := range file {
		if got := coreFriendlyNames[key]; got != entry.FriendlyName {
			t.Errorf("%s: code has %q, install/friendly-filenames.json has %q", key, got, entry.FriendlyName)
		}
	}
	for key := range coreFriendlyNames {
		if _, ok := file[key]; !ok {
			t.Errorf("%s is missing from install/friendly-filenames.json", key)
		}
	}
}

func TestCoreAssetCandidates(t *testing.T) {
	cases := []struct {
		target coreBuildTarget
		want   []string
	}{
		{coreBuildTarget{GOOS: "linux", GOARCH: "amd64", GOAMD64: "v3"},
			[]string{"dae-linux-x86_64_v3_avx2.zip", "dae-linux-x86_64_v2_sse.zip", "dae-linux-x86_64.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "amd64"}, []string{"dae-linux-x86_64.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "arm64"}, []string{"dae-linux-arm64.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "arm", GOARM: "7"},
			[]string{"dae-linux-armv7.zip", "dae-linux-armv6.zip", "dae-linux-armv5.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "arm", GOARM: "6,softfloat"},
			[]string{"dae-linux-armv6.zip", "dae-linux-armv5.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "arm", GOARM: "5"}, []string{"dae-linux-armv5.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "mipsle", GOMIPS: "softfloat"},
			[]string{"dae-linux-mips32le_softfloat.zip", "dae-linux-mips32le.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "mipsle", GOMIPS: "hardfloat"},
			[]string{"dae-linux-mips32le.zip", "dae-linux-mips32le_softfloat.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "mips", GOMIPS: "softfloat"},
			[]string{"dae-linux-mips32_softfloat.zip", "dae-linux-mips32.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "riscv64", GORISCV64: "rva22u64"},
			[]string{"dae-linux-riscv64_rva22u64.zip", "dae-linux-riscv64.zip", "dae-linux-riscv64_rva20u64.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "386"}, []string{"dae-linux-x86_32.zip"}},
		{coreBuildTarget{GOOS: "linux", GOARCH: "loong64"}, []string{"dae-linux-loongarch64.zip"}},
		{coreBuildTarget{GOOS: "darwin", GOARCH: "arm64"}, nil},
	}
	for _, c := range cases {
		if got := coreAssetCandidates(c.target); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: got %v, want %v", c.target, got, c.want)
		}
	}
	if got := coreBinaryName("dae-linux-mips32le_softfloat.zip"); got != "dae-linux-mips32le_softfloat" {
		t.Fatalf("binary name = %q", got)
	}
}

func TestCoreUpdateAvailable(t *testing.T) {
	cases := []struct {
		current, latest string
		want            bool
	}{
		{"2.1.4-tidal", "v2.1.4", false},
		{"v2.1.4", "v2.1.4", false},
		{"2.1.3-tidal", "v2.1.4", true},
		{"2.1.5-tidal", "v2.1.4", false},
		{"2.1.4-rc1", "v2.1.4", true},
		{"2.1.4", "v2.1.4-rc1", false},
		{"2.10.0-tidal", "v2.9.9", false},
		{"unstable-20261231.r100.abc", "v2.1.4", true},
		{"unknown", "v2.1.4", true},
		{"2.1.4", "", false},
	}
	for _, c := range cases {
		if got := coreUpdateAvailable(c.current, c.latest); got != c.want {
			t.Errorf("coreUpdateAvailable(%q, %q) = %v, want %v", c.current, c.latest, got, c.want)
		}
	}
}

var fakeELF = "\x7fELF fake dae binary"

func TestExtractCoreBinary(t *testing.T) {
	archive := buildZip(t,
		zipEntry{name: "geoip.dat", body: "geo"},
		zipEntry{name: "dae-linux-arm64", body: fakeELF},
		zipEntry{name: "example.dae", body: "conf"},
	)
	got, err := extractCoreBinary(archive, "dae-linux-arm64")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != fakeELF {
		t.Fatalf("binary = %q", got)
	}
	// A plain "dae" entry is accepted too.
	if _, err := extractCoreBinary(buildZip(t, zipEntry{name: "usr/bin/dae", body: fakeELF}), "dae-linux-arm64"); err != nil {
		t.Fatal(err)
	}
	for name, archive := range map[string][]byte{
		"missing":   buildZip(t, zipEntry{name: "geoip.dat", body: "geo"}),
		"not elf":   buildZip(t, zipEntry{name: "dae-linux-arm64", body: "#!/bin/sh\n"}),
		"not a zip": []byte("nope"),
	} {
		if _, err := extractCoreBinary(archive, "dae-linux-arm64"); upgradeStatus(err) != http.StatusUnprocessableEntity {
			t.Errorf("%s: err = %v, want 422", name, err)
		}
	}
}

func TestVerifyCoreDigest(t *testing.T) {
	archive := []byte("archive bytes")
	sum := sha256.Sum256(archive)
	good := fmt.Sprintf("d41d8cd98f00b204e9800998ecf8427e  dae-linux-arm64.zip  md5\n%s  dae-linux-arm64.zip  sha256\n", hex.EncodeToString(sum[:]))
	if err := verifyCoreDigest(archive, []byte(good)); err != nil {
		t.Fatal(err)
	}
	bad := strings.Repeat("0", 64) + "  dae-linux-arm64.zip  sha256\n"
	if err := verifyCoreDigest(archive, []byte(bad)); upgradeStatus(err) != http.StatusUnprocessableEntity {
		t.Fatalf("mismatch err = %v", err)
	}
	if err := verifyCoreDigest(archive, []byte("x  y  md5\n")); upgradeStatus(err) != http.StatusUnprocessableEntity {
		t.Fatalf("no sha256 err = %v", err)
	}
}

func newFakeExecutable(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "dae")
	if err := os.WriteFile(exe, []byte("\x7fELF old"), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestInstallCoreBinary(t *testing.T) {
	exe := newFakeExecutable(t)
	var smoked string
	smoke := func(_ context.Context, binary string) error { smoked = binary; return nil }
	if err := installCoreBinary(context.Background(), exe, []byte(fakeELF), smoke, nil, nil); err != nil {
		t.Fatal(err)
	}
	if smoked != exe+".new" {
		t.Fatalf("smoke test ran %q", smoked)
	}
	if got := readFile(t, exe); got != fakeELF {
		t.Fatalf("executable = %q", got)
	}
	if got := readFile(t, exe+".bak"); got != "\x7fELF old" {
		t.Fatalf("backup = %q", got)
	}
	if info, _ := os.Stat(exe); info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("executable mode = %v", info.Mode())
	}
	if _, err := os.Stat(exe + ".new"); !os.IsNotExist(err) {
		t.Fatal(".new left behind")
	}
}

func TestInstallCoreBinaryFailuresLeaveOldBinary(t *testing.T) {
	t.Run("smoke test", func(t *testing.T) {
		exe := newFakeExecutable(t)
		smoke := func(context.Context, string) error { return errors.New("exit status 2") }
		err := installCoreBinary(context.Background(), exe, []byte(fakeELF), smoke, nil, nil)
		if upgradeStatus(err) != http.StatusUnprocessableEntity {
			t.Fatalf("err = %v, want 422", err)
		}
		if got := readFile(t, exe); got != "\x7fELF old" {
			t.Fatalf("executable = %q", got)
		}
		if _, err := os.Stat(exe + ".new"); !os.IsNotExist(err) {
			t.Fatal(".new left behind")
		}
	})
	t.Run("rename", func(t *testing.T) {
		exe := newFakeExecutable(t)
		rename := func(string, string) error { return errors.New("injected rename failure") }
		err := installCoreBinary(context.Background(), exe, []byte(fakeELF), nil, rename, nil)
		if err == nil {
			t.Fatal("install succeeded")
		}
		if got := readFile(t, exe); got != "\x7fELF old" {
			t.Fatalf("executable = %q", got)
		}
		if _, err := os.Stat(exe + ".new"); !os.IsNotExist(err) {
			t.Fatal(".new left behind")
		}
	})
	t.Run("link falls back to copy", func(t *testing.T) {
		exe := newFakeExecutable(t)
		link := func(string, string) error { return errors.New("links unsupported") }
		if err := installCoreBinary(context.Background(), exe, []byte(fakeELF), nil, nil, link); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, exe+".bak"); got != "\x7fELF old" {
			t.Fatalf("backup = %q", got)
		}
	})
}

type fakeGitHub struct {
	server  *httptest.Server
	release string
	assets  map[string][]byte
	down    bool
}

func newFakeGitHub(t *testing.T, tag string, assets map[string][]byte) *fakeGitHub {
	t.Helper()
	gh := &fakeGitHub{release: tag, assets: assets}
	gh.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/qaz69s/dae/releases/latest":
			if gh.release == "" {
				http.NotFound(w, r)
				return
			}
			type asset struct {
				Name string `json:"name"`
				URL  string `json:"browser_download_url"`
			}
			var list []asset
			for name := range gh.assets {
				list = append(list, asset{Name: name, URL: gh.server.URL + "/download/" + name})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": gh.release, "assets": list})
		case strings.HasPrefix(r.URL.Path, "/download/"):
			data, ok := gh.assets[strings.TrimPrefix(r.URL.Path, "/download/")]
			if !ok || gh.down {
				http.Error(w, "gone", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(gh.server.Close)
	return gh
}

func newCoreTestServer(t *testing.T, gh *fakeGitHub, exe string, restarted *atomic.Int32) *Server {
	t.Helper()
	server := newTestServer(t, Config{
		Secret:         "operator-token-123456",
		EngineVersion:  "2.1.3-tidal",
		CoreUpdateRepo: "qaz69s/dae",
		CoreRestart:    func() { restarted.Add(1) },
	}, fakeRuntimeProvider{runtime: testRuntime()})
	server.coreTest = &coreTestHooks{
		executable: exe,
		target:     &coreBuildTarget{GOOS: "linux", GOARCH: "mipsle", GOMIPS: "softfloat"},
		apiBase:    gh.server.URL,
		smoke:      func(context.Context, string) error { return nil },
	}
	return server
}

func TestCoreUpgradeEndpoints(t *testing.T) {
	archive := buildZip(t, zipEntry{name: "dae-linux-mips32le_softfloat", body: fakeELF})
	sum := sha256.Sum256(archive)
	gh := newFakeGitHub(t, "v2.1.4", map[string][]byte{
		"dae-linux-mips32le.zip":                buildZip(t, zipEntry{name: "dae-linux-mips32le", body: "\x7fELF hard"}),
		"dae-linux-mips32le_softfloat.zip":      archive,
		"dae-linux-mips32le_softfloat.zip.dgst": []byte(hex.EncodeToString(sum[:]) + "  dae-linux-mips32le_softfloat.zip  sha256\n"),
	})
	exe := newFakeExecutable(t)
	var restarted atomic.Int32
	server := newCoreTestServer(t, gh, exe, &restarted)

	check := doRequest(server, http.MethodGet, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth)
	if check.Code != http.StatusOK {
		t.Fatalf("GET status = %d: %s", check.Code, check.Body.String())
	}
	body := decodeJSON(t, check)
	want := map[string]any{
		"current":          "2.1.3-tidal",
		"latest":           "v2.1.4",
		"asset":            "dae-linux-mips32le_softfloat.zip",
		"update_available": true,
		"source":           "https://github.com/qaz69s/dae/releases/latest",
	}
	if !reflect.DeepEqual(body, want) {
		t.Fatalf("GET body = %v, want %v", body, want)
	}

	caps := decodeJSON(t, doRequest(server, http.MethodGet, "/api/v1/capabilities", "127.0.0.1:1234", testAuth))
	resource := caps["resources"].(map[string]any)["core_upgrade"].(map[string]any)
	if resource["available"] != true || resource["source"] != "qaz69s/dae" {
		t.Fatalf("capabilities core_upgrade = %v", resource)
	}

	post := doRequest(server, http.MethodPost, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth)
	if post.Code != http.StatusAccepted {
		t.Fatalf("POST status = %d: %s", post.Code, post.Body.String())
	}
	accepted := decodeJSON(t, post)
	if accepted["from"] != "2.1.3-tidal" || accepted["to"] != "v2.1.4" || accepted["asset"] != "dae-linux-mips32le_softfloat.zip" {
		t.Fatalf("POST body = %v", accepted)
	}
	if got := readFile(t, exe); got != fakeELF {
		t.Fatalf("executable = %q", got)
	}
	if got := readFile(t, exe+".bak"); got != "\x7fELF old" {
		t.Fatalf("backup = %q", got)
	}
	// A second upgrade while the restart is pending is refused.
	if again := doRequest(server, http.MethodPost, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth); again.Code != http.StatusConflict {
		t.Fatalf("second POST status = %d", again.Code)
	}
	deadline := time.Now().Add(5 * time.Second)
	for restarted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if restarted.Load() != 1 {
		t.Fatalf("restart ran %d times", restarted.Load())
	}
}

func TestCoreUpgradeEndpointFailures(t *testing.T) {
	t.Run("no release", func(t *testing.T) {
		gh := newFakeGitHub(t, "", nil)
		var restarted atomic.Int32
		server := newCoreTestServer(t, gh, newFakeExecutable(t), &restarted)
		rec := doRequest(server, http.MethodGet, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("no asset for this machine", func(t *testing.T) {
		gh := newFakeGitHub(t, "v2.1.4", map[string][]byte{"dae-linux-arm64.zip": nil})
		var restarted atomic.Int32
		server := newCoreTestServer(t, gh, newFakeExecutable(t), &restarted)
		rec := doRequest(server, http.MethodGet, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusNotFound || errorCode(t, rec) != codeResourceNotFound {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("github unreachable", func(t *testing.T) {
		gh := newFakeGitHub(t, "v2.1.4", nil)
		gh.server.Close()
		var restarted atomic.Int32
		server := newCoreTestServer(t, gh, newFakeExecutable(t), &restarted)
		rec := doRequest(server, http.MethodGet, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("download failure", func(t *testing.T) {
		gh := newFakeGitHub(t, "v2.1.4", map[string][]byte{"dae-linux-mips32le_softfloat.zip": nil})
		gh.down = true
		exe := newFakeExecutable(t)
		var restarted atomic.Int32
		server := newCoreTestServer(t, gh, exe, &restarted)
		rec := doRequest(server, http.MethodPost, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		if got := readFile(t, exe); got != "\x7fELF old" || restarted.Load() != 0 {
			t.Fatalf("executable = %q, restarts = %d", got, restarted.Load())
		}
	})
	t.Run("checksum mismatch", func(t *testing.T) {
		gh := newFakeGitHub(t, "v2.1.4", map[string][]byte{
			"dae-linux-mips32le_softfloat.zip":      buildZip(t, zipEntry{name: "dae-linux-mips32le_softfloat", body: fakeELF}),
			"dae-linux-mips32le_softfloat.zip.dgst": []byte(strings.Repeat("a", 64) + "  x  sha256\n"),
		})
		exe := newFakeExecutable(t)
		var restarted atomic.Int32
		server := newCoreTestServer(t, gh, exe, &restarted)
		rec := doRequest(server, http.MethodPost, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		if got := readFile(t, exe); got != "\x7fELF old" {
			t.Fatalf("executable = %q", got)
		}
	})
	t.Run("smoke test failure", func(t *testing.T) {
		gh := newFakeGitHub(t, "v2.1.4", map[string][]byte{
			"dae-linux-mips32le_softfloat.zip": buildZip(t, zipEntry{name: "dae-linux-mips32le_softfloat", body: fakeELF}),
		})
		exe := newFakeExecutable(t)
		var restarted atomic.Int32
		server := newCoreTestServer(t, gh, exe, &restarted)
		server.coreTest.smoke = func(context.Context, string) error { return errors.New("illegal instruction") }
		rec := doRequest(server, http.MethodPost, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		if got := readFile(t, exe); got != "\x7fELF old" || restarted.Load() != 0 {
			t.Fatalf("executable = %q, restarts = %d", got, restarted.Load())
		}
		// The lock is released after a failure.
		if again := doRequest(server, http.MethodPost, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth); again.Code == http.StatusConflict {
			t.Fatal("lock not released after a failed upgrade")
		}
	})
	t.Run("disabled", func(t *testing.T) {
		server := newTestServer(t, Config{Secret: "operator-token-123456"}, fakeRuntimeProvider{runtime: testRuntime()})
		rec := doRequest(server, http.MethodPost, "/api/v1/core/upgrade", "127.0.0.1:1234", testAuth)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		caps := decodeJSON(t, doRequest(server, http.MethodGet, "/api/v1/capabilities", "127.0.0.1:1234", testAuth))
		if caps["resources"].(map[string]any)["core_upgrade"].(map[string]any)["available"] != false {
			t.Fatal("core_upgrade advertised without a repo")
		}
	})
}

// TestCoreSmokeTestRunsBinary exercises the real smoke test with a shell
// script standing in for dae.
func TestCoreSmokeTestRunsBinary(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok")
	if err := os.WriteFile(ok, []byte("#!/bin/sh\n[ \"$1\" = --version ] && echo dae 2.1.4\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runCoreSmokeTest(context.Background(), ok); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("#!/bin/sh\necho broken; exit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runCoreSmokeTest(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("err = %v", err)
	}
}
