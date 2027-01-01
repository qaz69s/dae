/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/nativeapi"
	"github.com/daeuniverse/dae/component/ruleset"
)

// ruleProviderErrors keeps the last download outcome of each url provider,
// by name, for the API. A successful download clears the entry.
var ruleProviderErrors = struct {
	mu   sync.Mutex
	errs map[string]error
}{errs: map[string]error{}}

func recordRuleProviderResult(name string, err error) {
	ruleProviderErrors.mu.Lock()
	defer ruleProviderErrors.mu.Unlock()
	if err == nil {
		delete(ruleProviderErrors.errs, name)
		return
	}
	ruleProviderErrors.errs[name] = err
}

func lastRuleProviderError(name string) error {
	ruleProviderErrors.mu.Lock()
	defer ruleProviderErrors.mu.Unlock()
	return ruleProviderErrors.errs[name]
}

// ruleProviderAPIReload is the reload a refresh from the API queues. It is
// installed by Runner.Run next to the fetcher and the refresher.
var ruleProviderAPIReload atomic.Pointer[func()]

func setRuleProviderAPIReload(reload func()) {
	if reload == nil {
		ruleProviderAPIReload.Store(nil)
		return
	}
	ruleProviderAPIReload.Store(&reload)
}

// ruleProviderRefreshMu serialises API refreshes of one provider with each
// other; the refresher and the fetcher write caches atomically, so a race
// with them only costs one extra download.
var ruleProviderRefreshMu sync.Mutex

// ruleSetStats is the part of a loaded rule set the API reports.
type ruleSetStats struct {
	total   int
	skipped int
	digest  string
	byFunc  map[string]int
}

func statsOf(rs *ruleset.RuleSet) ruleSetStats {
	st := ruleSetStats{total: rs.Len(), digest: rs.Digest, byFunc: map[string]int{}}
	for _, n := range rs.Skipped {
		st.skipped += n
	}
	for _, rule := range rs.Rules {
		st.byFunc[rule.Func]++
	}
	return st
}

func summariseRuleSets(set ruleset.Set) map[string]ruleSetStats {
	stats := make(map[string]ruleSetStats, len(set))
	for name, rs := range set {
		if rs != nil {
			stats[name] = statsOf(rs)
		}
	}
	return stats
}

func ruleProviderFileTime(path string) *string {
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	formatted := info.ModTime().UTC().Format(time.RFC3339)
	return &formatted
}

func projectRuleProvider(configDir string, p *ruleset.Provider, st *ruleSetStats, pending bool) nativeapi.RuleProvider {
	out := nativeapi.RuleProvider{
		Name:            p.Name,
		Behavior:        string(p.Behavior),
		Format:          string(p.Format),
		IntervalSeconds: uint64(max(p.Interval, 0) / time.Second),
		Status:          "loaded",
	}
	if p.URL != "" {
		out.Kind = "url"
		redacted := ruleset.RedactURL(p.URL)
		out.URLRedacted = &redacted
		out.UpdatedAt = ruleProviderFileTime(ruleset.CachePath(configDir, p))
	} else {
		out.Kind = "file"
		path := p.Path
		out.Path = &path
		out.UpdatedAt = ruleProviderFileTime(ruleset.LocalPath(configDir, p))
	}
	if pending || st == nil {
		out.Status = "pending"
	} else {
		out.RuleCount = uint64(st.total)
		out.SkippedCount = uint64(st.skipped)
	}
	if err := lastRuleProviderError(p.Name); err != nil {
		out.LastError = &nativeapi.SafeError{Code: "download_failed", Message: err.Error()}
	}
	return out
}

// ListRuleProviders projects the rule_provider section of the generation
// built last.
func (p *nativeAPIProvider) ListRuleProviders(ctx context.Context) (nativeapi.RuleProviderList, error) {
	if err := ctx.Err(); err != nil {
		return nativeapi.RuleProviderList{}, err
	}
	state := currentRuleProviders.Load()
	list := nativeapi.RuleProviderList{Providers: []nativeapi.RuleProvider{}}
	if state == nil {
		return list, nil
	}
	pending := make(map[string]bool, len(state.pending))
	for _, pp := range state.pending {
		pending[pp.Name] = true
	}
	configDir := ""
	if state.loader != nil {
		configDir = state.loader.ConfigDir
	}
	for i := range state.providers {
		pr := &state.providers[i]
		var st *ruleSetStats
		if v, ok := state.stats[pr.Name]; ok {
			st = &v
		}
		list.Providers = append(list.Providers, projectRuleProvider(configDir, pr, st, pending[pr.Name]))
	}
	return list, nil
}

// RefreshRuleProvider downloads one url provider now, through the running
// control plane, and queues a reload when the cache changed or the provider
// was still pending.
func (p *nativeAPIProvider) RefreshRuleProvider(ctx context.Context, name string) (nativeapi.RuleProvider, error) {
	state := currentRuleProviders.Load()
	if state == nil || state.loader == nil {
		return nativeapi.RuleProvider{}, &nativeapi.APIError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Message: "rule providers are not loaded yet"}
	}
	var provider *ruleset.Provider
	for i := range state.providers {
		if state.providers[i].Name == name {
			provider = &state.providers[i]
			break
		}
	}
	if provider == nil {
		return nativeapi.RuleProvider{}, &nativeapi.APIError{Status: http.StatusNotFound, Code: "resource_not_found", Message: "rule provider not found"}
	}
	wasPending := false
	for _, pp := range state.pending {
		if pp.Name == name {
			wasPending = true
			break
		}
	}
	configDir := state.loader.ConfigDir
	if provider.URL == "" {
		// A file provider has nothing to download: reload picks up edits.
		rs, err := state.loader.Load(provider)
		if err != nil {
			return nativeapi.RuleProvider{}, &nativeapi.APIError{Status: http.StatusConflict, Code: "state_conflict", Message: err.Error()}
		}
		st := statsOf(rs)
		if old, ok := state.stats[name]; ok && old.digest != st.digest {
			if reload := ruleProviderAPIReload.Load(); reload != nil {
				(*reload)()
			}
		}
		return projectRuleProvider(configDir, provider, &st, false), nil
	}
	if !ruleProviderProxyReady() {
		return nativeapi.RuleProvider{}, &nativeapi.APIError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Message: "no running generation to download through", RetryAfterSeconds: 5}
	}
	ruleProviderRefreshMu.Lock()
	defer ruleProviderRefreshMu.Unlock()
	data, rs, err := state.loader.Fetch(ctx, provider)
	recordRuleProviderResult(name, err)
	if err != nil {
		return nativeapi.RuleProvider{}, &nativeapi.APIError{Status: http.StatusBadGateway, Code: "temporarily_unavailable", Message: "download failed: " + err.Error()}
	}
	cachePath := ruleset.CachePath(configDir, provider)
	old, readErr := os.ReadFile(cachePath)
	changed := readErr != nil || !bytes.Equal(old, data)
	if changed {
		if err := ruleset.WriteCache(cachePath, data); err != nil {
			return nativeapi.RuleProvider{}, &nativeapi.APIError{Status: http.StatusInternalServerError, Code: "temporarily_unavailable", Message: "write cache: " + err.Error()}
		}
	} else {
		now := time.Now()
		_ = os.Chtimes(cachePath, now, now)
	}
	if changed || wasPending {
		if reload := ruleProviderAPIReload.Load(); reload != nil {
			(*reload)()
		}
	}
	st := statsOf(rs)
	return projectRuleProvider(configDir, provider, &st, false), nil
}

// ruleSetCallPattern matches one function call of a routing expression.
var ruleSetCallPattern = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)`)

// ruleSetParamPattern matches a `ruleset: name` parameter.
var ruleSetParamPattern = regexp.MustCompile(`ruleset\s*:\s*([A-Za-z0-9_][A-Za-z0-9_.-]*)`)

// ruleSetEntryFunc maps a routing or DNS function onto the rule-set entry
// function it takes from a provider.
func ruleSetEntryFunc(function string) string {
	switch function {
	case "domain", consts.Function_QName:
		return ruleset.FuncDomain
	case "dip", "ip":
		return ruleset.FuncIP
	case "dport", "port":
		return ruleset.FuncPort
	default:
		return function
	}
}

// ruleSetRefsOf returns the providers an expression references and how many
// of their entries it matches, from the set of the generation built last.
func ruleSetRefsOf(expression string, stats map[string]ruleSetStats) ([]string, *uint64) {
	if !strings.Contains(expression, "ruleset") {
		return nil, nil
	}
	seen := map[string]bool{}
	var names []string
	var total uint64
	add := func(name string, count int) {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
		total += uint64(count)
	}
	for _, call := range ruleSetCallPattern.FindAllStringSubmatch(expression, -1) {
		function, params := call[1], call[2]
		if function == "ruleset" {
			for _, name := range strings.Split(params, ",") {
				name = strings.TrimSpace(name)
				if name == "" {
					continue
				}
				add(name, stats[name].total)
			}
			continue
		}
		entryFunc := ruleSetEntryFunc(function)
		for _, m := range ruleSetParamPattern.FindAllStringSubmatch(params, -1) {
			name := m[1]
			add(name, stats[name].byFunc[entryFunc])
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	sort.Strings(names)
	return names, &total
}

// annotateRuleSetSizes fills rule_sets and size on the rules that reference
// rule providers.
func annotateRuleSetSizes(rules []nativeapi.RoutingRule) {
	state := currentRuleProviders.Load()
	if state == nil || len(state.stats) == 0 {
		return
	}
	for i := range rules {
		if rules[i].Kind != "rule" {
			continue
		}
		rules[i].RuleSets, rules[i].Size = ruleSetRefsOf(rules[i].Expression, state.stats)
	}
}
