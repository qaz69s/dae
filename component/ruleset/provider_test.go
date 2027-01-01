/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ruleset

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

type testServer struct {
	*httptest.Server
	body   atomic.Value // string
	status atomic.Int32
	hits   atomic.Int32
}

func newTestServer(t *testing.T, body string) *testServer {
	ts := &testServer{}
	ts.body.Store(body)
	ts.status.Store(http.StatusOK)
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.hits.Add(1)
		if code := int(ts.status.Load()); code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		_, _ = w.Write([]byte(ts.body.Load().(string)))
	}))
	t.Cleanup(ts.Close)
	return ts
}

func testLoader(dir string, now *time.Time) *Loader {
	log := logrus.New()
	log.SetOutput(os.Stderr)
	l := &Loader{Log: log, ConfigDir: dir, Client: func() *http.Client { return http.DefaultClient }, Timeout: 5 * time.Second}
	if now != nil {
		l.Now = func() time.Time { return *now }
	}
	return l
}

func TestLoaderDownloadsAndCaches(t *testing.T) {
	ts := newTestServer(t, "+.example.com\n")
	dir := t.TempDir()
	p := &Provider{Name: "cn", URL: ts.URL + "/cn.list", Behavior: BehaviorDomain, Format: FormatText, Interval: time.Hour}
	if err := testLoader(dir, nil).Download(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	cached, err := os.ReadFile(filepath.Join(dir, "rules", "cn.text"))
	if err != nil || string(cached) != "+.example.com\n" {
		t.Fatalf("cache = %q, %v", cached, err)
	}
	// Load reads the cache and never downloads, whatever its age.
	far := time.Now().Add(1000 * time.Hour)
	rs, err := testLoader(dir, &far).Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Len() != 1 || rs.Rules[0].Val != "example.com" {
		t.Fatalf("rules = %v", rs.Rules)
	}
	if ts.hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", ts.hits.Load())
	}
}

func TestLoaderDownloadKeepsCacheOnFailure(t *testing.T) {
	ts := newTestServer(t, "payload:\n  - 1.1.1.0/24\n")
	dir := t.TempDir()
	p := &Provider{Name: "ip", URL: ts.URL + "/ip.yaml", Behavior: BehaviorIPCIDR, Format: FormatYaml, Interval: time.Hour}
	if err := testLoader(dir, nil).Download(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	ts.status.Store(http.StatusBadGateway)
	if err := testLoader(dir, nil).Download(context.Background(), p); err == nil {
		t.Fatal("expected error")
	}
	// A payload that does not parse never replaces the cache.
	ts.status.Store(http.StatusOK)
	ts.body.Store("payload: [")
	if err := testLoader(dir, nil).Download(context.Background(), p); err == nil {
		t.Fatal("expected parse error")
	}
	if rs, err := testLoader(dir, nil).Load(p); err != nil || rs.Len() != 1 {
		t.Fatalf("rs=%v err=%v", rs, err)
	}
}

func TestLoaderMissingCacheIsPendingAndNeverDownloads(t *testing.T) {
	ts := newTestServer(t, "a.com\n")
	dir := t.TempDir()
	p := &Provider{Name: "gone", URL: ts.URL + "/gone.mrs?token=secret", Behavior: BehaviorDomain, Format: FormatMrs, Interval: time.Hour}
	_, err := testLoader(dir, nil).Load(p)
	if !errors.Is(err, ErrNotDownloaded) {
		t.Fatalf("err = %v, want ErrNotDownloaded", err)
	}
	// An unreadable cache counts as missing.
	_ = os.MkdirAll(filepath.Join(dir, "rules"), 0o755)
	_ = os.WriteFile(CachePath(dir, p), []byte("not mrs"), 0o600)
	if _, err = testLoader(dir, nil).Load(p); !errors.Is(err, ErrNotDownloaded) {
		t.Fatalf("err = %v, want ErrNotDownloaded", err)
	}
	if ts.hits.Load() != 0 {
		t.Fatalf("Load downloaded: hits = %d", ts.hits.Load())
	}
	ts.status.Store(http.StatusNotFound)
	err = testLoader(dir, nil).Download(context.Background(), p)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaks the query: %q", err)
	}
}

func TestLoaderLoadAllPending(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "local.txt"), []byte("a.com\n"), 0o600)
	providers := []Provider{
		{Name: "local", Path: "local.txt", Behavior: BehaviorDomain, Format: FormatText},
		{Name: "remote", URL: "https://example.invalid/x.mrs", Behavior: BehaviorDomain, Format: FormatMrs},
	}
	set, pending, err := testLoader(dir, nil).LoadAll(providers)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].Name != "remote" {
		t.Fatalf("pending = %+v", pending)
	}
	if !set.RuleSetPending("remote") || set.RuleSetPending("local") || set.RuleSetPending("nope") {
		t.Fatalf("RuleSetPending wrong: %+v", set)
	}
	if _, err := set.LookupRuleSet("remote"); err == nil || !strings.Contains(err.Error(), "not been downloaded") {
		t.Fatalf("err = %v", err)
	}
	// A missing local file stays a hard error.
	providers[0].Path = "missing.txt"
	if _, _, err := testLoader(dir, nil).LoadAll(providers); err == nil || !strings.Contains(err.Error(), `rule_provider "local"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestLoaderSizeLimit(t *testing.T) {
	ts := newTestServer(t, strings.Repeat("a.com\n", 100))
	l := testLoader(t.TempDir(), nil)
	l.MaxSize = 64
	p := &Provider{Name: "big", URL: ts.URL, Behavior: BehaviorDomain, Format: FormatText}
	if err := l.Download(context.Background(), p); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoaderIntervalZeroNeverRefreshes(t *testing.T) {
	ts := newTestServer(t, "a.com\n")
	dir := t.TempDir()
	p := &Provider{Name: "z", URL: ts.URL, Behavior: BehaviorDomain, Format: FormatText}
	if err := testLoader(dir, nil).Download(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	far := time.Now().Add(1000 * time.Hour)
	if changed, err := testLoader(dir, &far).Refresh(context.Background(), p); changed || err != nil {
		t.Fatalf("refresh with interval 0: %v %v", changed, err)
	}
	if ts.hits.Load() != 1 {
		t.Fatalf("hits = %d", ts.hits.Load())
	}
}

func TestLoaderLocalPath(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "r"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "r", "x.yaml"), []byte("payload:\n  - DOMAIN,a.com\n  - RULE-SET,x\n"), 0o600)
	p := &Provider{Name: "x", Path: "r/x.yaml", Behavior: BehaviorClassical, Format: FormatYaml}
	rs, err := testLoader(dir, nil).Load(p)
	if err != nil || rs.Len() != 1 || rs.Skipped["RULE-SET"] != 1 {
		t.Fatalf("rs=%+v err=%v", rs, err)
	}
	p.Path = "r/missing.yaml"
	if _, err := testLoader(dir, nil).Load(p); err == nil || errors.Is(err, ErrNotDownloaded) {
		t.Fatalf("missing local file: err = %v", err)
	}
}

func TestLoaderRefresh(t *testing.T) {
	ts := newTestServer(t, "a.com\n")
	dir := t.TempDir()
	p := &Provider{Name: "r", URL: ts.URL, Behavior: BehaviorDomain, Format: FormatText, Interval: time.Hour}
	l := testLoader(dir, nil)
	if err := l.Download(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	// Fresh cache: nothing to do.
	if changed, err := l.Refresh(context.Background(), p); changed || err != nil || ts.hits.Load() != 1 {
		t.Fatalf("changed=%v err=%v hits=%d", changed, err, ts.hits.Load())
	}
	later := time.Now().Add(2 * time.Hour)
	l2 := testLoader(dir, &later)
	// Stale, same content: unchanged, mtime renewed.
	if changed, err := l2.Refresh(context.Background(), p); changed || err != nil {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	info, _ := os.Stat(CachePath(dir, p))
	if !info.ModTime().Equal(later) {
		t.Fatalf("mtime %v not renewed to %v", info.ModTime(), later)
	}
	// Stale, new content: changed and written.
	ts.body.Store("b.com\n")
	evenLater := later.Add(2 * time.Hour)
	if changed, err := testLoader(dir, &evenLater).Refresh(context.Background(), p); !changed || err != nil {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if b, _ := os.ReadFile(CachePath(dir, p)); string(b) != "b.com\n" {
		t.Fatalf("cache = %q", b)
	}
	// Failing source: error, cache kept.
	ts.status.Store(http.StatusInternalServerError)
	far := evenLater.Add(2 * time.Hour)
	if _, err := testLoader(dir, &far).Refresh(context.Background(), p); err == nil {
		t.Fatal("expected refresh error")
	}
}

func TestValidationSet(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "local.txt"), []byte("a.com\n"), 0o600)
	providers := []Provider{
		{Name: "local", Path: "local.txt", Behavior: BehaviorDomain, Format: FormatText},
		{Name: "remote", URL: "https://example.invalid/x.mrs", Behavior: BehaviorIPCIDR, Format: FormatMrs},
		{Name: "cls", URL: "https://example.invalid/c.yaml", Behavior: BehaviorClassical, Format: FormatYaml},
	}
	set, err := ValidationSet(dir, providers)
	if err != nil {
		t.Fatal(err)
	}
	if set["local"].Len() != 1 || set["remote"].Rules[0].Func != FuncIP || set["cls"].Len() != 3 {
		t.Fatalf("set = %+v", set)
	}
	if _, err := set.LookupRuleSet("nope"); err == nil || !strings.Contains(err.Error(), "defined: cls, local, remote") {
		t.Fatalf("err = %v", err)
	}
	providers[0].Path = "missing.txt"
	if _, err := ValidationSet(dir, providers); err == nil {
		t.Fatal("missing local file accepted")
	}
}

func TestRedactURL(t *testing.T) {
	if got := redactURL("https://user:pw@host/p/x.mrs?token=1#f"); got != "https://host/p/x.mrs" {
		t.Fatal(got)
	}
}
