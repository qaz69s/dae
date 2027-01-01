/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package routing

import (
	"fmt"
	"strings"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/ruleset"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

const (
	// RuleSetParamKey is the param key that references a rule provider:
	// domain(ruleset:cn), dip(ruleset:telegram), qname(ruleset:cn).
	RuleSetParamKey = "ruleset"
	// RuleSetFunction is the shorthand function ruleset(cn) that expands
	// according to the provider's behavior.
	RuleSetFunction = "ruleset"
)

// RuleSetResolver returns the loaded rule set of a rule provider.
type RuleSetResolver interface {
	LookupRuleSet(name string) (*ruleset.RuleSet, error)
}

func (o *DatReaderOptimizer) lookupRuleSet(name string) (*ruleset.RuleSet, error) {
	if o.RuleSets == nil {
		return nil, fmt.Errorf("rule-set %q is not defined: no rule_provider is configured", name)
	}
	return o.RuleSets.LookupRuleSet(name)
}

// ruleSetTargetFunc maps the function a ruleset param is used in onto the
// function of the entries it takes from the set.
func ruleSetTargetFunc(function string) string {
	switch function {
	case consts.Function_QName:
		return ruleset.FuncDomain
	case "dip":
		return ruleset.FuncIP
	case "dport":
		return ruleset.FuncPort
	default:
		return function
	}
}

// ruleSetEntries selects the entries of rs usable in function.
//
//   - domain / qname take the domain entries;
//   - ip (dip) takes the CIDRs of an ipcidr set or the IP-CIDR entries of a
//     classical set; sip takes the CIDRs of an ipcidr set or the SRC-IP-CIDR
//     entries of a classical set (the DNS response function ip works like
//     ip);
//   - port, sport, pname, l4proto and dscp take the matching classical
//     entries.
func ruleSetEntries(function string, rs *ruleset.RuleSet) ([]ruleset.Rule, error) {
	target := ruleSetTargetFunc(function)
	switch rs.Behavior {
	case ruleset.BehaviorDomain:
		if target != ruleset.FuncDomain {
			return nil, fmt.Errorf("rule-set %q has behavior domain and can only be used in domain() or qname(), not %v()", rs.Name, function)
		}
		return rs.Rules, nil
	case ruleset.BehaviorIPCIDR:
		if target != ruleset.FuncIP && target != ruleset.FuncSourceIP {
			return nil, fmt.Errorf("rule-set %q has behavior ipcidr and can only be used in dip(), sip() or ip(), not %v()", rs.Name, function)
		}
		return rs.Rules, nil
	case ruleset.BehaviorClassical:
		switch target {
		case ruleset.FuncDomain, ruleset.FuncIP, ruleset.FuncSourceIP, ruleset.FuncPort,
			ruleset.FuncSourcePort, ruleset.FuncProcessName, ruleset.FuncL4Proto, ruleset.FuncDscp:
		default:
			return nil, fmt.Errorf("rule-set %q cannot be used in %v()", rs.Name, function)
		}
		var out []ruleset.Rule
		for _, r := range rs.Rules {
			if r.Func == target {
				out = append(out, r)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("rule-set %q has unknown behavior %q", rs.Name, rs.Behavior)
	}
}

// loadRuleSet expands one "ruleset:<name>" param of function into the
// provider's entries. Classical GEOSITE/GEOIP entries are expanded through
// the geodata files like a geosite:/geoip: param.
func (o *DatReaderOptimizer) loadRuleSet(function string, name string) ([]*config_parser.Param, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%v(ruleset:): empty rule-set name", function)
	}
	rs, err := o.lookupRuleSet(name)
	if err != nil {
		return nil, err
	}
	cacheKey := function + "\x00" + name + "\x00" + rs.Digest
	o.mu.Lock()
	if cached, ok := o.ruleSetCache[cacheKey]; ok {
		o.mu.Unlock()
		return cloneParams(cached), nil
	}
	o.mu.Unlock()

	entries, err := ruleSetEntries(function, rs)
	if err != nil {
		return nil, err
	}
	params := make([]*config_parser.Param, 0, len(entries))
	for _, e := range entries {
		switch e.Key {
		case "geosite":
			more, err := o.loadGeoSite("geosite", e.Val)
			if err != nil {
				return nil, fmt.Errorf("rule-set %q: GEOSITE,%v: %w", name, e.Val, err)
			}
			params = append(params, more...)
		case "geoip":
			more, err := o.loadGeoIp("geoip", e.Val)
			if err != nil {
				return nil, fmt.Errorf("rule-set %q: GEOIP,%v: %w", name, e.Val, err)
			}
			params = append(params, more...)
		default:
			params = append(params, &config_parser.Param{Key: e.Key, Val: e.Val})
		}
	}

	o.mu.Lock()
	if o.ruleSetCache == nil {
		o.ruleSetCache = make(map[string][]*config_parser.Param)
	}
	o.ruleSetCache[cacheKey] = cloneParams(params)
	o.mu.Unlock()
	return params, nil
}

func functionHasRuleSetParam(f *config_parser.Function) bool {
	for _, p := range f.Params {
		if p.Key == RuleSetParamKey {
			return true
		}
	}
	return false
}

func ruleSetNames(f *config_parser.Function) string {
	var names []string
	for _, p := range f.Params {
		if p.Key == RuleSetParamKey {
			names = append(names, RuleSetParamKey+":"+p.Val)
		}
	}
	return strings.Join(names, ", ")
}

// expandRuleSetFunctions rewrites every ruleset(<name>, ...) function into
// the routing functions its providers' entries belong to:
//
//	ruleset(cn) -> proxy                         (domain behavior)
//	  => domain(ruleset:cn) -> proxy
//	ruleset(tg) -> proxy                         (ipcidr behavior)
//	  => ip(ruleset:tg) -> proxy
//	ruleset(mixed) && l4proto(tcp) -> proxy      (classical)
//	  => domain(ruleset:mixed) && l4proto(tcp) -> proxy
//	     ip(ruleset:mixed) && l4proto(tcp) -> proxy
//	     port(ruleset:mixed) && l4proto(tcp) -> proxy
//
// A classical provider is an OR of its entries, so a rule using it becomes one
// rule per entry type, in the order the types first appear, each keeping the
// other functions of the rule. All of them share the outbound, so the first
// match wins exactly as the single rule would. The "ruleset:" params are then
// expanded by the param pass like geosite.
func (o *DatReaderOptimizer) expandRuleSetFunctions(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error) {
	needs := false
	for _, r := range rules {
		for _, f := range r.AndFunctions {
			if f.Name == RuleSetFunction {
				needs = true
			}
		}
	}
	if !needs {
		return rules, nil
	}
	out := make([]*config_parser.RoutingRule, 0, len(rules))
	queue := append([]*config_parser.RoutingRule(nil), rules...)
	for len(queue) > 0 {
		rule := queue[0]
		queue = queue[1:]
		idx := -1
		for i, f := range rule.AndFunctions {
			if f.Name == RuleSetFunction {
				idx = i
				break
			}
		}
		if idx < 0 {
			out = append(out, rule)
			continue
		}
		expanded, err := o.expandRuleSetFunction(rule.AndFunctions[idx])
		if err != nil {
			return nil, err
		}
		if rule.AndFunctions[idx].Not && len(expanded) > 1 {
			return nil, fmt.Errorf("!ruleset(%v): cannot negate a classical rule-set that mixes entry types (%d function groups); negate domain(ruleset:...), dip(ruleset:...) etc. separately", paramVals(rule.AndFunctions[idx]), len(expanded))
		}
		// Replace the function in a copy of the rule per function group,
		// keeping the expansion order. Re-queue at the front so a rule with
		// several ruleset() functions expands each of them in turn.
		replacements := make([]*config_parser.RoutingRule, 0, len(expanded))
		for _, fn := range expanded {
			fn.Not = rule.AndFunctions[idx].Not
			newRule := &config_parser.RoutingRule{
				AndFunctions: make([]*config_parser.Function, len(rule.AndFunctions)),
				Outbound:     rule.Outbound,
			}
			for i, f := range rule.AndFunctions {
				if i == idx {
					newRule.AndFunctions[i] = fn
					continue
				}
				newRule.AndFunctions[i] = cloneFunction(f)
			}
			replacements = append(replacements, newRule)
		}
		queue = append(replacements, queue...)
	}
	return out, nil
}

func paramVals(f *config_parser.Function) string {
	vals := make([]string, 0, len(f.Params))
	for _, p := range f.Params {
		vals = append(vals, p.Val)
	}
	return strings.Join(vals, ", ")
}

func cloneFunction(f *config_parser.Function) *config_parser.Function {
	nf := &config_parser.Function{Name: f.Name, Not: f.Not, Params: make([]*config_parser.Param, len(f.Params))}
	for i, p := range f.Params {
		np := *p
		nf.Params[i] = &np
	}
	return nf
}

// expandRuleSetFunction returns one function per entry type the named
// providers contain, each carrying "ruleset:<name>" params.
func (o *DatReaderOptimizer) expandRuleSetFunction(f *config_parser.Function) ([]*config_parser.Function, error) {
	if len(f.Params) == 0 {
		return nil, fmt.Errorf("ruleset(): at least one rule-set name is required")
	}
	var order []string
	byFunc := make(map[string]*config_parser.Function)
	add := func(fn, name string) {
		target, ok := byFunc[fn]
		if !ok {
			target = &config_parser.Function{Name: fn}
			byFunc[fn] = target
			order = append(order, fn)
		}
		target.Params = append(target.Params, &config_parser.Param{Key: RuleSetParamKey, Val: name})
	}
	for _, p := range f.Params {
		if p.Key != "" {
			return nil, fmt.Errorf("ruleset(%v:%v): ruleset() takes rule-set names without a key", p.Key, p.Val)
		}
		name := strings.TrimSpace(p.Val)
		rs, err := o.lookupRuleSet(name)
		if err != nil {
			return nil, err
		}
		switch rs.Behavior {
		case ruleset.BehaviorDomain:
			add(ruleset.FuncDomain, name)
		case ruleset.BehaviorIPCIDR:
			add(ruleset.FuncIP, name)
		case ruleset.BehaviorClassical:
			seen := make(map[string]struct{})
			for _, r := range rs.Rules {
				if _, ok := seen[r.Func]; ok {
					continue
				}
				seen[r.Func] = struct{}{}
				add(r.Func, name)
			}
			if len(seen) == 0 {
				return nil, fmt.Errorf("ruleset(%v): the classical rule-set has no entries dae can use", name)
			}
		default:
			return nil, fmt.Errorf("rule-set %q has unknown behavior %q", name, rs.Behavior)
		}
	}
	out := make([]*config_parser.Function, 0, len(order))
	for _, fn := range order {
		out = append(out, byFunc[fn])
	}
	return out, nil
}

// PendingRuleSetResolver is implemented by a RuleSetResolver that knows url
// providers which are configured but not downloaded yet (ruleset.Set).
type PendingRuleSetResolver interface {
	RuleSetPending(name string) bool
}

// RuleSetRefs returns the rule-provider names a rule references, through
// "ruleset:<name>" params or ruleset(<name>) functions, negated or not, in
// order of first appearance.
func RuleSetRefs(rule *config_parser.RoutingRule) []string {
	if rule == nil {
		return nil
	}
	var names []string
	seen := make(map[string]struct{})
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	for _, f := range rule.AndFunctions {
		if f == nil {
			continue
		}
		for _, p := range f.Params {
			switch {
			case f.Name == RuleSetFunction && p.Key == "":
				add(p.Val)
			case p.Key == RuleSetParamKey:
				add(p.Val)
			}
		}
	}
	return names
}

// PendingRuleSetRefs counts, per pending provider, the rules that reference
// it. A rule referencing two pending providers counts for both.
func PendingRuleSetRefs(rules []*config_parser.RoutingRule, pending func(name string) bool) map[string]int {
	counts := make(map[string]int)
	for _, rule := range rules {
		for _, name := range RuleSetRefs(rule) {
			if pending(name) {
				counts[name]++
			}
		}
	}
	return counts
}

// dropPendingRuleSetRules removes every rule that references a provider
// which has not been downloaded yet. The whole rule goes, whatever else it
// matches and whether the reference is negated: a rule is an AND of its
// functions, and dae cannot tell which outcome the user wants from a rule
// whose set is unknown, so the rule is simply absent until the provider is
// fetched and the configuration reloaded. The fallback always remains, so
// the result is a valid routing (possibly fallback only).
func (o *DatReaderOptimizer) dropPendingRuleSetRules(rules []*config_parser.RoutingRule) []*config_parser.RoutingRule {
	checker, ok := o.RuleSets.(PendingRuleSetResolver)
	if !ok {
		return rules
	}
	var out []*config_parser.RoutingRule
	for i, rule := range rules {
		drop := false
		for _, name := range RuleSetRefs(rule) {
			if checker.RuleSetPending(name) {
				drop = true
				break
			}
		}
		if !drop {
			if out != nil {
				out = append(out, rule)
			}
			continue
		}
		if out == nil {
			out = make([]*config_parser.RoutingRule, 0, len(rules)-1)
			out = append(out, rules[:i]...)
		}
		if o.Logger != nil {
			o.Logger.Debugf("Skipping rule %v: its rule provider is not downloaded yet", rule.String(true, false, false))
		}
	}
	if out == nil {
		return rules
	}
	return out
}
