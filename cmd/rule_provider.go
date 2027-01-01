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

	"github.com/daeuniverse/dae/component/ruleset"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/sirupsen/logrus"
)

// ruleProviderActivePlane returns the running control plane rule-provider
// downloads dial through. It is installed by Runner.Run once the first
// generation is up; before that (first start, `dae validate`) downloads go
// out directly.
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

// ruleProviderState is what the refresher works from: the providers of the
// generation built last and how to download them.
type ruleProviderState struct {
	providers []ruleset.Provider
	loader    *ruleset.Loader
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

// loadRuleProviders loads the rule_provider section for one generation.
// A config without providers returns a nil set, which makes every ruleset
// reference a configuration error.
func loadRuleProviders(ctx context.Context, log *logrus.Logger, conf *config.Config, configDir string) (ruleset.Set, error) {
	providers, err := conf.RuleProviders()
	if err != nil {
		return nil, err
	}
	loader := newRuleProviderLoader(log, conf, configDir)
	currentRuleProviders.Store(&ruleProviderState{providers: providers, loader: loader})
	if len(providers) == 0 {
		return nil, nil
	}
	start := time.Now()
	set, err := loader.LoadAll(ctx, providers)
	if err != nil {
		return nil, err
	}
	log.Infof("Rule providers loaded in %v", time.Since(start))
	return set, nil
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

// ruleProviderReloadRequest is queued by the refresher.
func queueRuleProviderReload(log *logrus.Logger, manager *reloadManager) func() {
	return func() {
		log.Infoln("[Reload] Rule provider content changed; reloading")
		manager.queueReloadRequest(log, reloadRequest{
			requestedAt:     time.Now(),
			requestedAtMono: monotonicNowNano(),
		})
	}
}
