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
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func useDefaultRuleProviderClient(t *testing.T) {
	t.Helper()
	prev := ruleProviderHTTPClient
	ruleProviderHTTPClient = func(*config.Config) func() *http.Client {
		return func() *http.Client { return http.DefaultClient }
	}
	t.Cleanup(func() { ruleProviderHTTPClient = prev })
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
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mixed.yaml"), []byte("payload:\n  - DOMAIN-SUFFIX,a.com\n  - IP-CIDR,1.1.1.0/24\n  - DST-PORT,443\n"), 0o600))
	conf := parseRuleProviderTestConfig(t, `
global {}
rule_provider {
  mixed { path: 'mixed.yaml'
    behavior: classical }
  remote { url: 'https://example.invalid/cn.mrs'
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

	bad := parseRuleProviderTestConfig(t, `
global {}
rule_provider {
  remote { url: 'https://example.invalid/cn.mrs'
    behavior: domain }
}
routing {
  dip(ruleset:remote) -> direct
  domain(ruleset:missing) -> direct
  fallback: direct
}
`)
	err := validateRoutingRules(logrus.New(), bad, []string{dir})
	require.Error(t, err)
	require.Contains(t, err.Error(), "behavior domain")
}

func TestLoadRuleProvidersAndRefresh(t *testing.T) {
	useDefaultRuleProviderClient(t)
	var body atomic.Value
	body.Store("+.a.com\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()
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
	// No control plane yet: the download goes out directly.
	setRuleProviderActivePlane(nil)
	set, err := loadRuleProviders(context.Background(), logrus.New(), conf, dir)
	require.NoError(t, err)
	require.Equal(t, 1, set["cn"].Len())
	cache := filepath.Join(dir, "rules", "cn.text")
	require.FileExists(t, cache)

	// Fresh cache: nothing to refresh.
	require.False(t, refreshRuleProvidersOnce(context.Background(), logrus.New()))

	// Stale cache and new content: the refresher reports a change and the
	// next load reads the new cache without downloading again.
	old := time.Now().Add(-2 * time.Minute)
	require.NoError(t, os.Chtimes(cache, old, old))
	body.Store("+.a.com\n+.b.com\n")
	require.True(t, refreshRuleProvidersOnce(context.Background(), logrus.New()))
	body.Store("garbage that would still parse as text.com\n")
	set, err = loadRuleProviders(context.Background(), logrus.New(), conf, dir)
	require.NoError(t, err)
	require.Equal(t, 2, set["cn"].Len())

	// The refresher's loop queues a reload on change.
	require.NoError(t, os.Chtimes(cache, old, old))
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

func TestLoadRuleProvidersMissingIsConfigError(t *testing.T) {
	useDefaultRuleProviderClient(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	conf := parseRuleProviderTestConfig(t, `
global {}
rule_provider {
  cn { url: '`+srv.URL+`/cn.mrs'
    behavior: domain }
}
routing {
  fallback: direct
}
`)
	_, err := loadRuleProviders(context.Background(), logrus.New(), conf, t.TempDir())
	require.Error(t, err)
	require.Contains(t, err.Error(), `rule_provider "cn"`)
	require.Contains(t, err.Error(), "no usable cache")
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
