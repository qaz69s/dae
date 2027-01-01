/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/component/ruleset"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/sirupsen/logrus"
)

// ruleProviderActivePlane returns the running control plane rule-provider
// downloads dial through. It is installed by Runner.Run once the first
// generation is up. Before that (first start, `dae validate`) nothing is
// downloaded at all: see loadRuleProviders.
var ruleProviderActivePlane atomic.Pointer[func() *control.ControlPlane]

func setRuleProviderActivePlane(active func() *control.ControlPlane) {
	if active == nil {
		ruleProviderActivePlane.Store(nil)
		return
	}
	ruleProviderActivePlane.Store(&active)
}

func currentRuleProviderPlane() *control.ControlPlane {
	if p := ruleProviderActivePlane.Load(); p != nil && *p != nil {
		return (*p)()
	}
	return nil
}

// ruleProviderProxyReady reports whether a control plane is running, so a
// download is routed by it (through the proxy for a proxied host) instead of
// going out directly. Downloads wait until it is. Tests replace it.
var ruleProviderProxyReady = func() bool { return currentRuleProviderPlane() != nil }

// ruleProviderState is what the fetcher and the refresher work from: the
// providers of the generation built last, the url providers it had to leave
// out because they were never downloaded, and how to download them.
type ruleProviderState struct {
	providers []ruleset.Provider
	pending   []ruleset.Provider
	loader    *ruleset.Loader
	// stats summarises what the generation loaded, by provider name, for
	// the API. Only counts are kept so the parsed entries can be freed once
	// the routing matchers are built; a pending provider has no entry.
	stats map[string]ruleSetStats
}

var currentRuleProviders atomic.Pointer[ruleProviderState]

// ruleProviderHTTPClient builds the download client. No group is forced:
// the host's routing verdict picks the outbound, the same path UI and core
// upgrades take without api.upgrade_outbound. Tests replace it, since the
// real dialer sets a socket mark.
var ruleProviderHTTPClient = func(conf *config.Config) func() *http.Client {
	return selfDialHTTPClient(conf, "", currentRuleProviderPlane, "Rule provider")
}

func newRuleProviderLoader(log *logrus.Logger, conf *config.Config, configDir string) *ruleset.Loader {
	return &ruleset.Loader{
		Log:       log,
		ConfigDir: configDir,
		Client:    ruleProviderHTTPClient(conf),
		Timeout:   ruleset.DefaultDownloadTimeout,
		MaxSize:   ruleset.MaxDownloadSize,
	}
}

// loadRuleProviders loads the rule_provider section for one generation from
// local files and the download cache. It never downloads: a url provider
// without a cache is left out, every routing and DNS rule referencing it is
// skipped for this generation (see routing.DatReaderOptimizer), and the
// fetcher downloads it through the running control plane and reloads. A
// config without providers returns a nil set, which makes every ruleset
// reference a configuration error.
func loadRuleProviders(log *logrus.Logger, conf *config.Config, configDir string) (ruleset.Set, error) {
	providers, err := conf.RuleProviders()
	if err != nil {
		return nil, err
	}
	loader := newRuleProviderLoader(log, conf, configDir)
	if len(providers) == 0 {
		currentRuleProviders.Store(&ruleProviderState{loader: loader})
		return nil, nil
	}
	start := time.Now()
	set, pending, err := loader.LoadAll(providers)
	if err != nil {
		return nil, err
	}
	currentRuleProviders.Store(&ruleProviderState{providers: providers, pending: pending, loader: loader, stats: summariseRuleSets(set)})
	if len(pending) > 0 {
		counts := pendingRuleProviderRefs(conf, set)
		for _, p := range pending {
			n := counts[p.Name]
			noun := "rules"
			if n == 1 {
				noun = "rule"
			}
			log.Warnf("rule provider %s not downloaded yet; %d %s referencing it skipped until it is fetched through the proxy", p.Name, n, noun)
		}
		kickRuleProviderFetcher()
	}
	log.Infof("Rule providers loaded in %v", time.Since(start))
	return set, nil
}

// pendingRuleProviderRefs counts the routing and DNS routing rules that
// reference each provider not downloaded yet.
func pendingRuleProviderRefs(conf *config.Config, set ruleset.Set) map[string]int {
	counts := make(map[string]int)
	for _, rules := range [][]*config_parser.RoutingRule{conf.Routing.Rules, conf.Dns.Routing.Request.Rules, conf.Dns.Routing.Response.Rules} {
		for name, n := range routing.PendingRuleSetRefs(rules, set.RuleSetPending) {
			counts[name] += n
		}
	}
	return counts
}

// ruleProviderFetchBackoff is the wait after each failed download of a
// missing provider; the last step repeats until a download succeeds.
var ruleProviderFetchBackoff = []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 5 * time.Minute}

// ruleProviderReloadDebounce batches providers downloaded close together into
// one reload.
var ruleProviderReloadDebounce = 3 * time.Second

var ruleProviderFetchKick = make(chan struct{}, 1)

// kickRuleProviderFetcher wakes the fetcher after a generation with missing
// providers was loaded.
func kickRuleProviderFetcher() {
	select {
	case ruleProviderFetchKick <- struct{}{}:
	default:
	}
}

type ruleProviderFetchAttempt struct {
	failures int
	next     time.Time
	done     bool
}

func ruleProviderFetchKey(p *ruleset.Provider) string {
	return p.Name + "\x00" + p.URL + "\x00" + string(p.Format)
}

func ruleProviderBackoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	if failures > len(ruleProviderFetchBackoff) {
		failures = len(ruleProviderFetchBackoff)
	}
	return ruleProviderFetchBackoff[failures-1]
}

// runRuleProviderFetcher downloads the url providers the current generation
// had to leave out, as soon as it runs and without waiting for their
// interval, through the running control plane. A failed download is retried
// with backoff. Once downloads succeed and none has succeeded for
// ruleProviderReloadDebounce, reload is called once; the reload loads the new
// caches and brings back the skipped rules.
func runRuleProviderFetcher(ctx context.Context, log *logrus.Logger, reload func()) {
	attempts := make(map[string]*ruleProviderFetchAttempt)
	var reloadAt time.Time
	for {
		state := currentRuleProviders.Load()
		live := make(map[string]struct{})
		var due []ruleset.Provider
		var dueAttempts []*ruleProviderFetchAttempt
		now := time.Now()
		if state != nil && state.loader != nil {
			for i := range state.pending {
				p := state.pending[i]
				key := ruleProviderFetchKey(&p)
				live[key] = struct{}{}
				a := attempts[key]
				if a == nil {
					a = &ruleProviderFetchAttempt{next: now}
					attempts[key] = a
				}
				if !a.done && !now.Before(a.next) {
					due = append(due, p)
					dueAttempts = append(dueAttempts, a)
				}
			}
		}
		for key := range attempts {
			if _, ok := live[key]; !ok {
				delete(attempts, key)
			}
		}

		if len(due) > 0 && !ruleProviderProxyReady() {
			// No control plane to route through (between generations): try
			// again shortly rather than going out directly.
			for _, a := range dueAttempts {
				a.next = now.Add(time.Second)
			}
			due = nil
		}
		if len(due) > 0 {
			errs := make([]error, len(due))
			var wg sync.WaitGroup
			sem := make(chan struct{}, 4)
			for i := range due {
				wg.Add(1)
				go func() {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					errs[i] = state.loader.Download(ctx, &due[i])
				}()
			}
			wg.Wait()
			if ctx.Err() != nil {
				return
			}
			for i, err := range errs {
				a := dueAttempts[i]
				recordRuleProviderResult(due[i].Name, err)
				if err == nil {
					a.done = true
					reloadAt = time.Now().Add(ruleProviderReloadDebounce)
					log.Infof("rule_provider %q: downloaded through the proxy", due[i].Name)
					continue
				}
				a.failures++
				wait := ruleProviderBackoff(a.failures)
				a.next = time.Now().Add(wait)
				log.Warnf("rule_provider %q: download failed (attempt %d), retrying in %v: %v", due[i].Name, a.failures, wait, err)
			}
		}

		if !reloadAt.IsZero() && !time.Now().Before(reloadAt) {
			reloadAt = time.Time{}
			reload()
		}

		wake := reloadAt
		for _, a := range attempts {
			if !a.done && (wake.IsZero() || a.next.Before(wake)) {
				wake = a.next
			}
		}
		var timer *time.Timer
		var timerC <-chan time.Time
		if !wake.IsZero() {
			timer = time.NewTimer(max(time.Until(wake), 0))
			timerC = timer.C
		}
		select {
		case <-ctx.Done():
		case <-ruleProviderFetchKick:
		case <-timerC:
		}
		if timer != nil {
			timer.Stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// validationRuleSets resolves rule providers for a dry-run validation
// without any download: path providers and cached url providers are parsed,
// a url provider that was never downloaded validates against a placeholder.
func validationRuleSets(conf *config.Config, configDir string) (ruleset.Set, error) {
	providers, err := conf.RuleProviders()
	if err != nil {
		return nil, err
	}
	return ruleset.ValidationSet(configDir, providers)
}

// ruleProviderRefreshTick is how often the refresher checks whether a
// provider's cache has outlived its interval.
var ruleProviderRefreshTick = time.Minute

// runRuleProviderRefresher refreshes url providers whose cache is older than
// their interval and calls reload when a payload changed. The reload then
// loads the fresh cache like any other reload, so the kernel maps are rebuilt
// by the normal reload path.
func runRuleProviderRefresher(ctx context.Context, log *logrus.Logger, reload func()) {
	ticker := time.NewTicker(ruleProviderRefreshTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !ruleProviderProxyReady() {
			continue
		}
		if refreshRuleProvidersOnce(ctx, log) {
			reload()
		}
	}
}

func refreshRuleProvidersOnce(ctx context.Context, log *logrus.Logger) (changed bool) {
	state := currentRuleProviders.Load()
	if state == nil || state.loader == nil {
		return false
	}
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	sem := make(chan struct{}, 4)
	for i := range state.providers {
		p := state.providers[i]
		if p.URL == "" || p.Interval <= 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			updated, err := state.loader.Refresh(ctx, &p)
			recordRuleProviderResult(p.Name, err)
			if err != nil {
				log.Warnf("rule_provider %q: refresh failed, keeping the current copy: %v", p.Name, err)
				return
			}
			if updated {
				log.Infof("rule_provider %q: content changed", p.Name)
				mu.Lock()
				changed = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return changed
}

// dnsRoutingUsesRuleSet reports whether the DNS routing references a rule
// provider. Its content is not part of the DNS fingerprint, so a reload
// treats such DNS routing as changed.
func dnsRoutingUsesRuleSet(dns config.Dns) bool {
	for _, rules := range [][]*config_parser.RoutingRule{dns.Routing.Request.Rules, dns.Routing.Response.Rules} {
		for _, rule := range rules {
			if rule == nil {
				continue
			}
			for _, f := range rule.AndFunctions {
				if f.Name == "ruleset" {
					return true
				}
				for _, p := range f.Params {
					if p.Key == "ruleset" {
						return true
					}
				}
			}
		}
	}
	return false
}

// queueRuleProviderReload returns the reload the refresher and the fetcher
// call: the same request `dae reload` queues. reason is logged.
func queueRuleProviderReload(log *logrus.Logger, manager *reloadManager, reason string) func() {
	return func() {
		log.Infoln("[Reload] " + reason + "; reloading")
		manager.queueReloadRequest(log, reloadRequest{
			requestedAt:     time.Now(),
			requestedAtMono: monotonicNowNano(),
		})
	}
}
