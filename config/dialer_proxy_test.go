/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"strings"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func parseGroupsConfig(t *testing.T, groups string) (*Config, error) {
	t.Helper()
	sections, err := config_parser.Parse(`
global {}
group {
` + groups + `
}
routing {
    fallback: direct
}
`)
	if err != nil {
		t.Fatalf("Parse error = %v", err)
	}
	return New(sections)
}

func TestGroupDialerProxyParses(t *testing.T) {
	conf, err := parseGroupsConfig(t, `
    a {
        filter: subtag(a)
        policy: min_moving_avg
    }
    b {
        filter: subtag(b)
        policy: min_moving_avg
        dialer_proxy: a
    }
`)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	if got := conf.Group[0].DialerProxy; got != "" {
		t.Fatalf("group a dialer_proxy = %q, want empty", got)
	}
	if got := conf.Group[1].DialerProxy; got != "a" {
		t.Fatalf("group b dialer_proxy = %q, want a", got)
	}
}

func TestGroupDialerProxyRejectsInvalidReferences(t *testing.T) {
	cases := []struct {
		name   string
		groups string
		want   string
	}{
		{
			name:   "missing",
			groups: `b { policy: min  dialer_proxy: nope }`,
			want:   `group "b": dialer_proxy refers to group "nope", which does not exist`,
		},
		{
			name:   "self",
			groups: `b { policy: min  dialer_proxy: b }`,
			want:   `group "b": dialer_proxy cannot refer to the group itself`,
		},
		{
			name:   "direct",
			groups: `b { policy: min  dialer_proxy: direct }`,
			want:   `is a built-in outbound, not a group`,
		},
		{
			name: "two-cycle",
			groups: `a { policy: min  dialer_proxy: b }
b { policy: min  dialer_proxy: a }`,
			want: `dialer_proxy forms a cycle: a -> b -> a`,
		},
		{
			name: "three-cycle",
			groups: `a { policy: min  dialer_proxy: c }
b { policy: min  dialer_proxy: a }
c { policy: min  dialer_proxy: b }
d { policy: min }`,
			want: `forms a cycle`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseGroupsConfig(t, tc.groups)
			if err == nil {
				t.Fatalf("New error = nil, want %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestGroupDialerProxyOrderPutsTransitFirst(t *testing.T) {
	groups := []Group{
		{Name: "landing", DialerProxy: "mid"},
		{Name: "plain"},
		{Name: "mid", DialerProxy: "transit"},
		{Name: "transit"},
	}
	if err := ValidateGroupDialerProxy(groups); err != nil {
		t.Fatalf("ValidateGroupDialerProxy = %v", err)
	}
	order := GroupDialerProxyOrder(groups)
	pos := make(map[string]int)
	for i, idx := range order {
		pos[groups[idx].Name] = i
	}
	if len(order) != len(groups) {
		t.Fatalf("order = %v, want %d entries", order, len(groups))
	}
	if !(pos["transit"] < pos["mid"] && pos["mid"] < pos["landing"]) {
		t.Fatalf("order = %v does not put transit groups first", order)
	}
}

func TestGroupDialerProxyMarshalRoundTrip(t *testing.T) {
	conf, err := parseGroupsConfig(t, `
    a { policy: min }
    b { policy: min  dialer_proxy: a }
`)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	b, err := conf.Marshal(4)
	if err != nil {
		t.Fatalf("Marshal = %v", err)
	}
	out := string(b)
	if !strings.Contains(out, `dialer_proxy:"a"`) {
		t.Fatalf("marshalled group lacks dialer_proxy:\n%s", out)
	}
	if strings.Count(out, "dialer_proxy") != 1 {
		t.Fatalf("marshalled group writes dialer_proxy for a group without it:\n%s", out)
	}
}

func TestFilterAnnotationDialerProxyParses(t *testing.T) {
	conf, err := parseGroupsConfig(t, `
    a { filter: subtag(sub_a)  policy: min_moving_avg }
    mixed {
        filter: subtag(sub_b) [dialer_proxy: a, add_latency: 10ms]
        filter: subtag(sub_c)
        policy: min_moving_avg
    }
`)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	mixed := conf.Group[1]
	if mixed.DialerProxy != "" {
		t.Fatalf("group-level dialer_proxy = %q, want empty", mixed.DialerProxy)
	}
	edges := GroupDialerProxyEdges(mixed)
	if len(edges) != 1 || edges[0].Via != "a" || edges[0].Filter != 0 {
		t.Fatalf("edges = %+v, want one edge to a from filter line 0", edges)
	}
	if via, ok := FilterAnnotationDialerProxy(mixed.FilterAnnotation[1]); ok || via != "" {
		t.Fatalf("line 1 dialer_proxy = %q/%v, want none", via, ok)
	}
	out, err := conf.Marshal(4)
	if err != nil {
		t.Fatalf("Marshal = %v", err)
	}
	if !strings.Contains(string(out), "dialer_proxy") {
		t.Fatalf("marshalled config lost the annotation:\n%s", out)
	}
	sections, err := config_parser.Parse(string(out))
	if err != nil {
		t.Fatalf("re-parse marshalled config: %v\n%s", err, out)
	}
	again, err := New(sections)
	if err != nil {
		t.Fatalf("New(marshalled) = %v", err)
	}
	if e := GroupDialerProxyEdges(again.Group[1]); len(e) != 1 || e[0].Via != "a" {
		t.Fatalf("round-trip edges = %+v", e)
	}
}

func TestFilterAnnotationDialerProxyRejectsInvalidReferences(t *testing.T) {
	cases := []struct {
		name   string
		groups string
		want   string
	}{
		{
			name:   "missing",
			groups: `b { filter: subtag(x) [dialer_proxy: nope]  policy: min }`,
			want:   `group "b": filter annotation dialer_proxy (on "filter: subtag(x)") refers to group "nope", which does not exist`,
		},
		{
			name:   "self",
			groups: `b { filter: subtag(x) [dialer_proxy: b]  policy: min }`,
			want:   `group "b": filter annotation dialer_proxy (on "filter: subtag(x)") cannot refer to the group itself`,
		},
		{
			name:   "direct",
			groups: `b { filter: subtag(x) [dialer_proxy: direct]  policy: min }`,
			want:   `"direct" is a built-in outbound, not a group`,
		},
		{
			name:   "block",
			groups: `b { filter: subtag(x) [dialer_proxy: block]  policy: min }`,
			want:   `"block" is a built-in outbound, not a group`,
		},
		{
			name: "annotation-cycle",
			groups: `a { filter: subtag(x) [dialer_proxy: b]  policy: min }
b { filter: subtag(y) [dialer_proxy: a]  policy: min }`,
			want: `dialer_proxy forms a cycle: a -> b -> a`,
		},
		{
			name: "group-level-and-annotation-cycle",
			groups: `a { filter: subtag(x)  filter: subtag(y) [dialer_proxy: c]  policy: min }
b { policy: min  dialer_proxy: a }
c { policy: min  dialer_proxy: b }`,
			want: `dialer_proxy forms a cycle: a -> c -> b -> a`,
		},
		{
			name: "cycle-only-through-second-line",
			groups: `t { policy: min }
a { filter: subtag(x) [dialer_proxy: t]  filter: subtag(y) [dialer_proxy: b]  policy: min }
b { filter: subtag(z) [dialer_proxy: a]  policy: min }`,
			want: `forms a cycle: a -> b -> a`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseGroupsConfig(t, tc.groups)
			if err == nil {
				t.Fatalf("New error = nil, want %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestFilterAnnotationDialerProxyAcceptsDiamond(t *testing.T) {
	// Two lines to two transits, and a transit that itself chains: no cycle.
	_, err := parseGroupsConfig(t, `
    t1 { filter: subtag(x)  policy: min }
    t2 { filter: subtag(y)  policy: min  dialer_proxy: t1 }
    m {
        filter: subtag(a) [dialer_proxy: t1]
        filter: subtag(b) [dialer_proxy: t2]
        filter: subtag(c)
        policy: min
        dialer_proxy: t2
    }
`)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
}

func TestGroupDialerProxyOrderFollowsAnnotations(t *testing.T) {
	sections, err := config_parser.Parse(`
global {}
group {
    mixed { filter: subtag(b) [dialer_proxy: t2]  filter: subtag(c) [dialer_proxy: t1]  policy: min }
    t1 { policy: min }
    t2 { policy: min  dialer_proxy: t1 }
}
routing { fallback: direct }
`)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := New(sections)
	if err != nil {
		t.Fatal(err)
	}
	order := GroupDialerProxyOrder(conf.Group)
	pos := map[string]int{}
	for i, idx := range order {
		pos[conf.Group[idx].Name] = i
	}
	if !(pos["t1"] < pos["t2"] && pos["t2"] < pos["mixed"]) {
		t.Fatalf("order %v does not put transits first", order)
	}
}

func TestDialerProxyTransitsFollowsChains(t *testing.T) {
	conf, err := parseGroupsConfig(t, `
    entry {
        filter: subtag(entry)
        policy: min_moving_avg
        dialer_proxy: mid
    }
    mid {
        filter: subtag(mid)
        filter: subtag(mid2) [dialer_proxy: edge]
        policy: min_moving_avg
    }
    edge {
        filter: subtag(edge)
        policy: min_moving_avg
    }
    unrelated {
        filter: subtag(x)
        policy: min_moving_avg
        dialer_proxy: other
    }
    other {
        filter: subtag(other)
        policy: min_moving_avg
    }
`)
	if err != nil {
		t.Fatal(err)
	}
	got := DialerProxyTransits(conf.Group, map[string]struct{}{"entry": {}})
	if strings.Join(got, ",") != "mid,edge" {
		t.Fatalf("transits = %v, want [mid edge]", got)
	}
	// A transit already referenced by routing is not reported again.
	got = DialerProxyTransits(conf.Group, map[string]struct{}{"entry": {}, "mid": {}})
	if strings.Join(got, ",") != "edge" {
		t.Fatalf("transits = %v, want [edge]", got)
	}
	if got := DialerProxyTransits(conf.Group, map[string]struct{}{"proxy": {}}); len(got) != 0 {
		t.Fatalf("transits of a group without dialer_proxy = %v", got)
	}
}
