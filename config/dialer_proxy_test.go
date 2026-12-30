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
