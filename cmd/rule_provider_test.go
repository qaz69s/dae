/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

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

	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

func useDefaultRuleProviderClient(t *testing.T) {
	t.Helper()
	prev := ruleProviderHTTPClient
	ruleProviderHTTPClient = func(*config.Config) func() *http.Client {
		return func() *http.Client { return http.DefaultClient }
	}
	prevReady := ruleProviderProxyReady
	ruleProviderProxyReady = func() bool { return true }
	t.Cleanup(func() {
		ruleProviderHTTPClient = prev
		ruleProviderProxyReady = prevReady
	})
}

func parseRuleProviderTestConfig(t *testing.T, src string) *config.Config {
	t.Helper()
	sections, err := config_parser.Parse(src)
	require.NoError(t, err)
	conf, err := config.New(sections)
	require.NoError(t, err)
	return conf
}

func TestValidateRoutingRulesResolvesRuleProviders(t *testing.T) {
	useDefaultRuleProviderClient(t)
	srv := newCountingServer(t, "+.a.com\n")
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mixed.yaml"), []byte("payload:\n  - DOMAIN-SUFFIX,a.com\n  - IP-CIDR,1.1.1.0/24\n  - DST-PORT,443\n"), 0o600))
	conf := parseRuleProviderTestConfig(t, `
global {}
rule_provider {
  mixed { path: 'mixed.yaml'
    behavior: classical }
  remote { url: '`+srv.URL+`/cn.mrs'
    behavior: domain }
}
routing {
  ruleset(mixed) -> direct
  domain(ruleset:remote) -> block
  fallback: direct
}
dns {
  upstream { local: 'udp://127.0.0.1:53' }
  routing {
    request {
      qname(ruleset:remote) -> local
      fallback: asis
    }
  }
}
`)
	require.NoError(t, validateRoutingRules(logrus.New(), conf, []string{dir}))
	require.NoError(t, validateDnsRouting(logrus.New(), conf, []string{dir}))
	// Validation never downloads and writes no cache.
	require.Zero(t, srv.hits.Load())
	require.NoDirExists(t, filepath.Join(dir, "rules"))

	// Rules are checked in parallel, so each bad rule gets its own config.
	for rule, want := range map[string]string{
		"dip(ruleset:remote) -> direct":     "behavior domain",
		"domain(ruleset:missing) -> direct": `rule-set "missing" is not defined`,
	} {
		bad := parseRuleProviderTestConfig(t, `
global {}
rule_provider {
  remote { url: 'https://example.invalid/cn.mrs'
    behavior: domain }
}
routing {
  `+rule+`
  fallback: direct
}
`)
		err := validateRoutingRules(logrus.New(), bad, []string{dir})
		require.Error(t, err, rule)
		require.Contains(t, err.Error(), want)
	}
}

type countingServer struct {
	*httptest.Server
	body  atomic.Value // string
	fails atomic.Int32 // requests still to fail with 502
	hits  atomic.Int32
}

func newCountingServer(t *testing.T, body string) *countingServer {
	t.Helper()
	cs := &countingServer{}
	cs.body.Store(body)
	cs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.hits.Add(1)
		if cs.fails.Load() > 0 {
			cs.fails.Add(-1)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(cs.body.Load().(string)))
	}))
	t.Cleanup(cs.Close)
	return cs
}

// fastRuleProviderFetcher shortens the fetcher's backoff and debounce.
func fastRuleProviderFetcher(t *testing.T, backoff []time.Duration, debounce time.Duration) {
	t.Helper()
	prevBackoff, prevDebounce := ruleProviderFetchBackoff, ruleProviderReloadDebounce
	ruleProviderFetchBackoff, ruleProviderReloadDebounce = backoff, debounce
	t.Cleanup(func() {
		ruleProviderFetchBackoff, ruleProviderReloadDebounce = prevBackoff, prevDebounce
		currentRuleProviders.Store(nil)
		select {
		case <-ruleProviderFetchKick:
		default:
		}
	})
}

type reloadCounter struct {
	n  atomic.Int32
	ch chan struct{}
}

func newReloadCounter() *reloadCounter { return &reloadCounter{ch: make(chan struct{}, 16)} }

func (r *reloadCounter) reload() {
	r.n.Add(1)
	r.ch <- struct{}{}
}

func (r *reloadCounter) wait(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case <-r.ch:
	case <-time.After(d):
		t.Fatal("no reload requested")
	}
}

func testLogger() (*logrus.Logger, *logtest.Hook) {
	log, hook := logtest.NewNullLogger()
	log.SetLevel(logrus.DebugLevel)
	return log, hook
}

func warnings(hook *logtest.Hook) []string {
	var out []string
	for _, e := range hook.AllEntries() {
		if e.Level == logrus.WarnLevel {
			out = append(out, e.Message)
		}
	}
	return out
}

func TestLoadRuleProvidersWithoutCacheStartsWithoutTheirRules(t *testing.T) {
	useDefaultRuleProviderClient(t)
	fastRuleProviderFetcher(t, ruleProviderFetchBackoff, ruleProviderReloadDebounce)
	srv := newCountingServer(t, "+.a.com\n")
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "local.txt"), []byte("b.com\n"), 0o600))
	conf := parseRuleProviderTestConfig(t, `
global {}
rule_provider {
  cn { url: '`+srv.URL+`/cn.list'
    behavior: domain }
  ip { url: '`+srv.URL+`/ip.list'
    behavior: ipcidr }
  local { path: 'local.txt'
    behavior: domain }
}
routing {
  domain(ruleset:cn) -> proxy
  ruleset(cn) && l4proto(tcp) -> proxy
  ruleset(local) -> direct
  dip(ruleset:ip) && domain(ruleset:local) -> proxy
  domain(ruleset:cn, suffix: keep.example) -> proxy
  fallback: direct
}
dns {
  upstream { local: 'udp://127.0.0.1:53' }
  routing {
    request {
      qname(ruleset:cn) -> local
      fallback: asis
    }
    response {
      ip(ruleset:ip) -> accept
      fallback: accept
    }
  }
}
`)
	log, hook := testLogger()
	set, err := loadRuleProviders(log, conf, dir)
	require.NoError(t, err)
	require.Zero(t, srv.hits.Load(), "start-up must never download")
	require.True(t, set.RuleSetPending("cn"))
	require.True(t, set.RuleSetPending("ip"))
	require.Equal(t, 1, set["local"].Len())
	require.ElementsMatch(t, []string{
		"rule provider cn not downloaded yet; 4 rules referencing it skipped until it is fetched through the proxy",
		"rule provider ip not downloaded yet; 2 rules referencing it skipped until it is fetched through the proxy",
	}, warnings(hook))
	state := currentRuleProviders.Load()
	require.Len(t, state.pending, 2)

	// The generation compiles without the skipped rules; the DNS sections
	// are left with their fallback only, which is valid.
	prog, err := routing.NewNormalizedProgram(conf.Routing.Rules, conf.Routing.Fallback,
		&routing.DatReaderOptimizer{Logger: log, RuleSets: set})
	require.NoError(t, err)
	require.Len(t, prog.Rules, 1)
	require.Equal(t, "direct", prog.Rules[0].Outbound.Name)
	require.NoError(t, dns.ValidateRoutingWithRuleSets(log, &conf.Dns, []string{dir}, set))

	// A missing local path is still a hard configuration error.
	require.NoError(t, os.Remove(filepath.Join(dir, "local.txt")))
	_, err = loadRuleProviders(log, conf, dir)
	require.Error(t, err)
	require.Contains(t, err.Error(), `rule_provider "local"`)
	require.Zero(t, srv.hits.Load())
}

func TestRuleProviderFetcherDownloadsThenReloadsOnce(t *testing.T) {
	useDefaultRuleProviderClient(t)
	fastRuleProviderFetcher(t, []time.Duration{time.Hour}, 200*time.Millisecond)
	srv := newCountingServer(t, "+.a.com\n")
	dir := t.TempDir()
	conf := parseRuleProviderTestConfig(t, `
global {}
rule_provider {
  cn { url: '`+srv.URL+`/cn.list'
    behavior: domain }
  more { url: '`+srv.URL+`/more.list'
    behavior: domain
    interval: 0 }
}
routing {
  domain(ruleset:cn, ruleset:more) -> proxy
  fallback: direct
}
`)
	log, _ := testLogger()
	// No control plane yet: nothing is downloaded.
	ready := atomic.Bool{}
	ruleProviderProxyReady = ready.Load
	_, err := loadRuleProviders(log, conf, dir)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rc := newReloadCounter()
	done := make(chan struct{})
	go func() {
		runRuleProviderFetcher(ctx, log, rc.reload)
		close(done)
	}()
	time.Sleep(300 * time.Millisecond)
	require.Zero(t, srv.hits.Load(), "downloaded without a control plane")

	// The control plane is up: both providers are fetched at once, without
	// waiting for an interval, and one reload follows.
	ready.Store(true)
	start := time.Now()
	rc.wait(t, 5*time.Second)
	require.GreaterOrEqual(t, time.Since(start), 200*time.Millisecond, "reload not debounced")
	require.EqualValues(t, 2, srv.hits.Load())
	require.FileExists(t, filepath.Join(dir, "rules", "cn.text"))
	require.FileExists(t, filepath.Join(dir, "rules", "more.text"))
	time.Sleep(400 * time.Millisecond)
	require.EqualValues(t, 1, rc.n.Load(), "several providers must share one reload")
	require.EqualValues(t, 2, srv.hits.Load(), "a downloaded provider was fetched again")

	// The reload loads the caches: nothing is pending and the rules are back.
	set, err := loadRuleProviders(log, conf, dir)
	require.NoError(t, err)
	require.Empty(t, currentRuleProviders.Load().pending)
	prog, err := routing.NewNormalizedProgram(conf.Routing.Rules, conf.Routing.Fallback,
		&routing.DatReaderOptimizer{Logger: log, RuleSets: set})
	require.NoError(t, err)
	require.Len(t, prog.Rules, 1)
	time.Sleep(100 * time.Millisecond)
	require.EqualValues(t, 1, rc.n.Load())
	require.EqualValues(t, 2, srv.hits.Load())

	cancel()
	<-done
}

func TestRuleProviderFetcherRetriesWithBackoff(t *testing.T) {
	useDefaultRuleProviderClient(t)
	fastRuleProviderFetcher(t, []time.Duration{50 * time.Millisecond, 150 * time.Millisecond}, 10*time.Millisecond)
	srv := newCountingServer(t, "+.a.com\n")
	srv.fails.Store(3)
	dir := t.TempDir()
	conf := parseRuleProviderTestConfig(t, `
global {}
rule_provider {
  cn { url: '`+srv.URL+`/cn.list'
    behavior: domain }
}
routing {
  domain(ruleset:cn) -> proxy
  fallback: direct
}
`)
	log, hook := testLogger()
	_, err := loadRuleProviders(log, conf, dir)
	require.NoError(t, err)
	hook.Reset()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rc := newReloadCounter()
	start := time.Now()
	go runRuleProviderFetcher(ctx, log, rc.reload)
	rc.wait(t, 5*time.Second)
	// Failures at 0, then after 50ms, 150ms and 150ms (the last step
	// repeats): the fourth attempt succeeds.
	require.EqualValues(t, 4, srv.hits.Load())
	require.GreaterOrEqual(t, time.Since(start), 350*time.Millisecond)
	require.EqualValues(t, 1, rc.n.Load())
	var retries []string
	for _, w := range warnings(hook) {
		if strings.Contains(w, "download failed") {
			retries = append(retries, w)
		}
	}
	require.Len(t, retries, 3)
	require.Contains(t, retries[0], "attempt 1")
	require.Contains(t, retries[0], "retrying in 50ms")
	require.Contains(t, retries[2], "retrying in 150ms")
	require.FileExists(t, filepath.Join(dir, "rules", "cn.text"))
}

func TestLoadRuleProvidersAndRefresh(t *testing.T) {
	useDefaultRuleProviderClient(t)
	srv := newCountingServer(t, "+.a.com\n")
	dir := t.TempDir()
	conf := parseRuleProviderTestConfig(t, `
global {}
rule_provider {
  cn { url: '`+srv.URL+`/cn.list'
    behavior: domain
    interval: 60 }
}
routing {
  ruleset(cn) -> direct
  fallback: direct
}
`)
	cache := filepath.Join(dir, "rules", "cn.text")
	require.NoError(t, os.MkdirAll(filepath.Dir(cache), 0o750))
	require.NoError(t, os.WriteFile(cache, []byte("+.a.com\n"), 0o600))
	set, err := loadRuleProviders(logrus.New(), conf, dir)
	require.NoError(t, err)
	require.Equal(t, 1, set["cn"].Len())

	// Fresh cache: nothing to refresh.
	require.False(t, refreshRuleProvidersOnce(context.Background(), logrus.New()))

	// Stale cache and new content: the refresher reports a change and the
	// next load reads the new cache without downloading again.
	old := time.Now().Add(-2 * time.Minute)
	require.NoError(t, os.Chtimes(cache, old, old))
	srv.body.Store("+.a.com\n+.b.com\n")
	require.True(t, refreshRuleProvidersOnce(context.Background(), logrus.New()))
	srv.body.Store("garbage that would still parse as text.com\n")
	set, err = loadRuleProviders(logrus.New(), conf, dir)
	require.NoError(t, err)
	require.Equal(t, 2, set["cn"].Len())

	// Even a stale cache is loaded as is at start-up: renewing it is the
	// refresher's job, through the proxy.
	require.NoError(t, os.Chtimes(cache, old, old))
	hits := srv.hits.Load()
	_, err = loadRuleProviders(logrus.New(), conf, dir)
	require.NoError(t, err)
	require.Equal(t, hits, srv.hits.Load())

	// The refresher's loop queues a reload on change.
	prevTick := ruleProviderRefreshTick
	ruleProviderRefreshTick = 10 * time.Millisecond
	defer func() { ruleProviderRefreshTick = prevTick }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reloaded := make(chan struct{}, 1)
	go runRuleProviderRefresher(ctx, logrus.New(), func() {
		select {
		case reloaded <- struct{}{}:
		default:
		}
	})
	select {
	case <-reloaded:
	case <-time.After(5 * time.Second):
		t.Fatal("refresher did not request a reload")
	}
}

func TestDnsConfigEqualTreatsRuleSetRoutingAsChanged(t *testing.T) {
	src := `
global {}
routing { fallback: direct }
dns {
  upstream { local: 'udp://127.0.0.1:53' }
  routing {
    request {
      qname(ruleset:cn) -> local
      fallback: asis
    }
  }
}
`
	a := parseRuleProviderTestConfig(t, src)
	b := parseRuleProviderTestConfig(t, src)
	require.True(t, dnsRoutingUsesRuleSet(a.Dns))
	require.False(t, dnsConfigEqual(a, b))
	require.False(t, dnsCachePolicyEqual(a, b))

	plain := parseRuleProviderTestConfig(t, "global {}\nrouting { fallback: direct }\n")
	require.False(t, dnsRoutingUsesRuleSet(plain.Dns))
	require.True(t, dnsConfigEqual(plain, plain))
}
