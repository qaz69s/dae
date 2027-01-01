/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"reflect"
	"testing"

	"github.com/daeuniverse/dae/component/ruleset"
)

func TestRuleSetRefsOf(t *testing.T) {
	set := ruleset.Set{
		"cn":      {Name: "cn", Rules: []ruleset.Rule{{Func: ruleset.FuncDomain}, {Func: ruleset.FuncDomain}}},
		"ip":      {Name: "ip", Rules: []ruleset.Rule{{Func: ruleset.FuncIP}, {Func: ruleset.FuncIP}, {Func: ruleset.FuncIP}}},
		"mix":     {Name: "mix", Rules: []ruleset.Rule{{Func: ruleset.FuncDomain}, {Func: ruleset.FuncIP}, {Func: ruleset.FuncSourceIP}}},
		"pending": nil,
	}
	cases := []struct {
		expr  string
		names []string
		size  int
		none  bool
	}{
		{expr: "domain(geosite: cn)", none: true},
		{expr: "domain(ruleset: cn)", names: []string{"cn"}, size: 2},
		{expr: "dip(ruleset:ip)", names: []string{"ip"}, size: 3},
		{expr: "ruleset(cn, ip)", names: []string{"cn", "ip"}, size: 5},
		{expr: "dip(ruleset: mix) && l4proto(tcp)", names: []string{"mix"}, size: 1},
		{expr: "domain(ruleset: pending)", names: []string{"pending"}, size: 0},
	}
	for _, c := range cases {
		names, size := ruleSetRefsOf(c.expr, summariseRuleSets(set))
		if c.none {
			if names != nil || size != nil {
				t.Fatalf("%s: want no refs, got %v %v", c.expr, names, size)
			}
			continue
		}
		if !reflect.DeepEqual(names, c.names) || size == nil || *size != uint64(c.size) {
			t.Fatalf("%s: got %v %v, want %v %d", c.expr, names, size, c.names, c.size)
		}
	}
}
