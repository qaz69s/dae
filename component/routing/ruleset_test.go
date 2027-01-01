/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package routing

import (
	"strings"
	"testing"

	"github.com/daeuniverse/dae/component/ruleset"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/sirupsen/logrus"
)

func parseRoutingRules(t *testing.T, body string) []*config_parser.RoutingRule {
	t.Helper()
	sections, err := config_parser.Parse("routing {\n" + body + "\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	var rules []*config_parser.RoutingRule
	for _, item := range sections[0].Items {
		if r, ok := item.Value.(*config_parser.RoutingRule); ok {
			rules = append(rules, r)
		}
	}
	return rules
}

func testRuleSets(t *testing.T) ruleset.Set {
	t.Helper()
	mk := func(name, data string, b ruleset.Behavior) *ruleset.RuleSet {
		rs, err := ruleset.Parse(name, []byte(data), b, ruleset.FormatText)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	return ruleset.Set{
		"cn":    mk("cn", "+.cn.example\nexact.example\n", ruleset.BehaviorDomain),
		"tg":    mk("tg", "91.108.4.0/22\n2001:67c:4e8::/48\n", ruleset.BehaviorIPCIDR),
		"mixed": mk("mixed", "DOMAIN-SUFFIX,m.example\nIP-CIDR,1.1.1.0/24\nDOMAIN,x.example\nDST-PORT,443\nUSER-AGENT,foo\n", ruleset.BehaviorClassical),
		"doms":  mk("doms", "DOMAIN,only.example\n", ruleset.BehaviorClassical),
		"empty": mk("empty", "", ruleset.BehaviorDomain),
	}
}

func optimizeWithRuleSets(t *testing.T, rs RuleSetResolver, body string) ([]*config_parser.RoutingRule, error) {
	t.Helper()
	return ApplyRulesOptimizers(parseRoutingRules(t, body),
		&AliasOptimizer{},
		&DatReaderOptimizer{Logger: logrus.New(), RuleSets: rs},
	)
}

func renderRules(rules []*config_parser.RoutingRule) string {
	var lines []string
	for _, r := range rules {
		lines = append(lines, strings.ReplaceAll(r.String(false, false, true), `"`, ""))
	}
	return strings.Join(lines, "\n")
}

func TestRuleSetParamExpansion(t *testing.T) {
	rules, err := optimizeWithRuleSets(t, testRuleSets(t), `
domain(ruleset:cn, suffix: keep.example) -> direct
dip(ruleset:tg) -> proxy
sip(ruleset:tg) -> proxy
dip(ruleset:mixed) -> proxy
dport(ruleset:mixed) -> proxy
`)
	if err != nil {
		t.Fatal(err)
	}
	got := renderRules(rules)
	for _, want := range []string{
		"domain(suffix: cn.example, full: exact.example, suffix: keep.example) -> direct",
		"ip(91.108.4.0/22, 2001:67c:4e8::/48) -> proxy",
		"sip(91.108.4.0/22, 2001:67c:4e8::/48) -> proxy",
		"ip(1.1.1.0/24) -> proxy",
		"port(443) -> proxy",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
}

func TestRuleSetShorthandExpansion(t *testing.T) {
	rules, err := optimizeWithRuleSets(t, testRuleSets(t), `
ruleset(cn) -> direct
ruleset(tg) -> proxy
ruleset(mixed) && l4proto(tcp) -> proxy
ruleset(cn, doms) -> block
!ruleset(cn) && dport(80) -> direct
`)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"domain(suffix: cn.example, full: exact.example) -> direct",
		"ip(91.108.4.0/22, 2001:67c:4e8::/48) -> proxy",
		"domain(suffix: m.example, full: x.example) && l4proto(tcp) -> proxy",
		"ip(1.1.1.0/24) && l4proto(tcp) -> proxy",
		"port(443) && l4proto(tcp) -> proxy",
		"domain(suffix: cn.example, full: exact.example, full: only.example) -> block",
		"!domain(suffix: cn.example, full: exact.example) && port(80) -> direct",
	}, "\n")
	if got := renderRules(rules); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestRuleSetQNameExpansion(t *testing.T) {
	rules := parseRoutingRules(t, "qname(ruleset:cn) -> alidns")
	out, err := ApplyRulesOptimizers(rules, &DatReaderOptimizer{Logger: logrus.New(), RuleSets: testRuleSets(t)})
	if err != nil {
		t.Fatal(err)
	}
	if got := renderRules(out); got != "qname(suffix: cn.example, full: exact.example) -> alidns" {
		t.Fatal(got)
	}
}

func TestRuleSetErrors(t *testing.T) {
	sets := testRuleSets(t)
	for _, c := range []struct {
		body string
		want string
	}{
		{"domain(ruleset:nope) -> direct", `rule-set "nope" is not defined`},
		{"dip(ruleset:cn) -> direct", "behavior domain"},
		{"domain(ruleset:tg) -> direct", "behavior ipcidr"},
		{"sport(ruleset:mixed) -> direct", "no entries usable"},
		{"ruleset(empty) -> direct", "no entries usable"},
		{"!ruleset(mixed) -> direct", "cannot negate"},
		{"ruleset(k: cn) -> direct", "without a key"},
		{"mac(ruleset:cn) -> direct", "behavior domain"},
	} {
		_, err := optimizeWithRuleSets(t, sets, c.body)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: err = %v, want %q", c.body, err, c.want)
		}
	}
	// No resolver at all.
	if _, err := optimizeWithRuleSets(t, nil, "ruleset(cn) -> direct"); err == nil || !strings.Contains(err.Error(), "no rule_provider") {
		t.Fatalf("err = %v", err)
	}
}

func TestRuleSetRulesWithoutReferencesAreUntouched(t *testing.T) {
	rules, err := optimizeWithRuleSets(t, nil, "domain(suffix: a.example) -> direct")
	if err != nil {
		t.Fatal(err)
	}
	if got := renderRules(rules); got != "domain(suffix: a.example) -> direct" {
		t.Fatal(got)
	}
}

func TestPendingRuleSetRulesAreDropped(t *testing.T) {
	set := testRuleSets(t)
	set["late"] = nil // configured url provider, not downloaded yet
	body := `
domain(ruleset:cn) -> direct
domain(ruleset:late) -> proxy
ruleset(late) -> proxy
!ruleset(late) && l4proto(tcp) -> direct
dip(ruleset:tg) && domain(ruleset:late) -> proxy
domain(ruleset:cn, ruleset:late) -> direct
dport(443) -> proxy
`
	counts := PendingRuleSetRefs(parseRoutingRules(t, body), set.RuleSetPending)
	if counts["late"] != 5 || len(counts) != 1 {
		t.Fatalf("counts = %v", counts)
	}
	rules, err := optimizeWithRuleSets(t, set, body)
	if err != nil {
		t.Fatal(err)
	}
	got := renderRules(rules)
	want := "domain(suffix: cn.example, full: exact.example) -> direct\nport(443) -> proxy"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}

	// Every rule referencing it: only the fallback remains, which is valid.
	prog, err := NewNormalizedProgram(parseRoutingRules(t, "domain(ruleset:late) -> proxy"), "direct",
		&DatReaderOptimizer{Logger: logrus.New(), RuleSets: set})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(prog.Rules); n != 0 {
		t.Fatalf("rules = %d, want 0", n)
	}

	// An undefined name is still an error, and so is a loaded set with no
	// entries for the function.
	if _, err := optimizeWithRuleSets(t, set, "domain(ruleset:nope) -> direct"); err == nil {
		t.Fatal("undefined rule-set accepted")
	}
	if _, err := optimizeWithRuleSets(t, set, "dip(ruleset:doms) -> direct"); err == nil {
		t.Fatal("empty function accepted")
	}
}
