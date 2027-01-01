/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ruleset

import (
	"context"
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
	rs, err := testLoader(dir, nil).Load(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Len() != 1 || rs.Rules[0].Val != "example.com" {
		t.Fatalf("rules = %v", rs.Rules)
	}
	cached, err := os.ReadFile(filepath.Join(dir, "rules", "cn.text"))
	if err != nil || string(cached) != "+.example.com\n" {
		t.Fatalf("cache = %q, %v", cached, err)
	}

	// A fresh cache is used without downloading.
	if _, err = testLoader(dir, nil).Load(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if ts.hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", ts.hits.Load())
	}
}

func TestLoaderFallsBackToCacheOnFailure(t *testing.T) {
	ts := newTestServer(t, "1.1.1.0/24\n")
	dir := t.TempDir()
	p := &Provider{Name: "ip", URL: ts.URL + "/ip.txt", Behavior: BehaviorIPCIDR, Format: FormatText, Interval: time.Hour}
	if _, err := testLoader(dir, nil).Load(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	// Stale cache, server failing: the cache is used.
	later := time.Now().Add(2 * time.Hour)
	ts.status.Store(http.StatusBadGateway)
	rs, err := testLoader(dir, &later).Load(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Len() != 1 || ts.hits.Load() != 2 {
		t.Fatalf("len=%d hits=%d", rs.Len(), ts.hits.Load())
	}
	// Stale cache, server returning garbage that does not parse: the cache
	// is used and is not overwritten.
	ts.status.Store(http.StatusOK)
	ts.body.Store("payload: [")
	p.Format = FormatYaml
	_ = os.Rename(filepath.Join(dir, "rules", "ip.text"), filepath.Join(dir, "rules", "ip.yaml"))
	_ = os.WriteFile(filepath.Join(dir, "rules", "ip.yaml"), []byte("payload:\n  - 1.1.1.0/24\n"), 0o600)
	old := time.Now().Add(-3 * time.Hour)
	_ = os.Chtimes(filepath.Join(dir, "rules", "ip.yaml"), old, old)
	if rs, err = testLoader(dir, nil).Load(context.Background(), p); err != nil || rs.Len() != 1 {
		t.Fatalf("rs=%v err=%v", rs, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "rules", "ip.yaml")); !strings.Contains(string(b), "1.1.1.0/24") {
		t.Fatalf("cache overwritten: %q", b)
	}
}

func TestLoaderMissingWithoutCacheIsAnError(t *testing.T) {
	ts := newTestServer(t, "")
	ts.status.Store(http.StatusNotFound)
	p := &Provider{Name: "gone", URL: ts.URL + "/gone.mrs?token=secret", Behavior: BehaviorDomain, Format: FormatMrs, Interval: time.Hour}
	_, err := testLoader(t.TempDir(), nil).Load(context.Background(), p)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	for _, want := range []string{`rule_provider "gone"`, "no usable cache", "404"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "secret") {
		t.Fatalf("error leaks the query: %q", msg)
	}
}

func TestLoaderSizeLimit(t *testing.T) {
	ts := newTestServer(t, strings.Repeat("a.com\n", 100))
	l := testLoader(t.TempDir(), nil)
	l.MaxSize = 64
	p := &Provider{Name: "big", URL: ts.URL, Behavior: BehaviorDomain, Format: FormatText}
	if _, err := l.Load(context.Background(), p); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoaderIntervalZeroUsesCacheForever(t *testing.T) {
	ts := newTestServer(t, "a.com\n")
	dir := t.TempDir()
	p := &Provider{Name: "z", URL: ts.URL, Behavior: BehaviorDomain, Format: FormatText}
	if _, err := testLoader(dir, nil).Load(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	far := time.Now().Add(1000 * time.Hour)
	if _, err := testLoader(dir, &far).Load(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if ts.hits.Load() != 1 {
		t.Fatalf("hits = %d", ts.hits.Load())
	}
	if changed, err := testLoader(dir, &far).Refresh(context.Background(), p); changed || err != nil {
		t.Fatalf("refresh with interval 0: %v %v", changed, err)
	}
}

func TestLoaderLocalPath(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "r"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "r", "x.yaml"), []byte("payload:\n  - DOMAIN,a.com\n  - RULE-SET,x\n"), 0o600)
	p := &Provider{Name: "x", Path: "r/x.yaml", Behavior: BehaviorClassical, Format: FormatYaml}
	rs, err := testLoader(dir, nil).Load(context.Background(), p)
	if err != nil || rs.Len() != 1 || rs.Skipped["RULE-SET"] != 1 {
		t.Fatalf("rs=%+v err=%v", rs, err)
	}
	p.Path = "r/missing.yaml"
	if _, err := testLoader(dir, nil).Load(context.Background(), p); err == nil {
		t.Fatal("missing local file accepted")
	}
}

func TestLoaderRefresh(t *testing.T) {
	ts := newTestServer(t, "a.com\n")
	dir := t.TempDir()
	p := &Provider{Name: "r", URL: ts.URL, Behavior: BehaviorDomain, Format: FormatText, Interval: time.Hour}
	l := testLoader(dir, nil)
	if _, err := l.Load(context.Background(), p); err != nil {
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
