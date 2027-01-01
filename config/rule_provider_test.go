/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/ruleset"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/stretchr/testify/require"
)

func newConfigFromText(t *testing.T, text string) (*Config, error) {
	t.Helper()
	sections, err := config_parser.Parse(text)
	require.NoError(t, err)
	return New(sections)
}

const ruleProviderConfig = `
global {}
rule_provider {
    cn {
        url: 'https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo/geosite/cn.mrs'
        behavior: domain
        format: mrs
        interval: 86400
    }
    local_one {
        path: 'rules/x.yaml'
        behavior: classical
    }
    tg {
        url: 'https://example.com/telegram.list'
        behavior: ipcidr
        interval: 12h
    }
    frozen {
        url: 'https://example.com/f.txt'
        behavior: domain
        format: text
        interval: 0
    }
}
routing {
    ruleset(cn) -> direct
    dip(ruleset:tg) -> direct
    fallback: direct
}
`

func TestRuleProviderDecode(t *testing.T) {
	conf, err := newConfigFromText(t, ruleProviderConfig)
	require.NoError(t, err)
	require.Len(t, conf.RuleProvider, 4)
	require.Equal(t, "cn", conf.RuleProvider[0].Name)
	require.Equal(t, "86400", conf.RuleProvider[1].Interval, "default interval")

	providers, err := conf.RuleProviders()
	require.NoError(t, err)
	require.Equal(t, ruleset.Provider{
		Name: "cn", URL: "https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo/geosite/cn.mrs",
		Behavior: ruleset.BehaviorDomain, Format: ruleset.FormatMrs, Interval: 24 * time.Hour,
	}, providers[0])
	require.Equal(t, ruleset.Provider{
		Name: "local_one", Path: "rules/x.yaml",
		Behavior: ruleset.BehaviorClassical, Format: ruleset.FormatYaml, Interval: 24 * time.Hour,
	}, providers[1])
	require.Equal(t, ruleset.FormatText, providers[2].Format, "inferred from .list")
	require.Equal(t, 12*time.Hour, providers[2].Interval)
	require.Equal(t, time.Duration(0), providers[3].Interval)

	// The section round-trips through Marshal.
	out, err := conf.Marshal(2)
	require.NoError(t, err)
	again, err := newConfigFromText(t, string(out))
	require.NoError(t, err)
	require.Equal(t, conf.RuleProvider, again.RuleProvider)
}

func TestRuleProviderMarshalOmitsEmptySection(t *testing.T) {
	conf, err := newConfigFromText(t, "global {}\nrouting {\nfallback: direct\n}\n")
	require.NoError(t, err)
	out, err := conf.Marshal(2)
	require.NoError(t, err)
	require.NotContains(t, string(out), "rule_provider")
}

func TestRuleProviderValidation(t *testing.T) {
	for _, c := range []struct {
		body string
		want string
	}{
		{"a { behavior: domain }", "one of url or path"},
		{"a { url: 'https://x/a'\n path: '/a'\n behavior: domain }", "mutually exclusive"},
		{"a { url: 'ftp://x/a'\n behavior: domain }", "http(s)"},
		{"a { url: 'https://x/a'\n behavior: geo }", "unknown behavior"},
		{"a { url: 'https://x/a'\n behavior: domain\n format: json }", "unknown format"},
		{"a { url: 'https://x/a.mrs'\n behavior: classical }", "mrs format supports only"},
		{"a { url: 'https://x/a'\n behavior: domain\n interval: 10 }", "at least"},
		{"a { url: 'https://x/a'\n behavior: domain\n interval: -1 }", "negative"},
		{"a { url: 'https://x/a'\n behavior: domain\n interval: soon }", "invalid interval"},
		{"a { url: 'https://x/a' }", "behavior"},
		{"a { url: 'https://x/a'\n behavior: domain }\na { path: '/b'\n behavior: domain }", "defined twice"},
		{"a { url: 'https://x/a'\n behavior: domain\n color: red }", "unexpected key"},
	} {
		_, err := newConfigFromText(t, "global {}\nrule_provider {\n"+c.body+"\n}\nrouting {\nfallback: direct\n}\n")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: err = %v, want %q", c.body, err, c.want)
		}
	}
}
