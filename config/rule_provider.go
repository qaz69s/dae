/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/component/ruleset"
)

// DefaultRuleProviderInterval is the refresh interval of a url provider
// without an interval.
const DefaultRuleProviderInterval = 24 * time.Hour

// ParseRuleProviderInterval reads an interval: plain seconds or a Go duration.
func ParseRuleProviderInterval(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return DefaultRuleProviderInterval, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n < 0 {
			return 0, fmt.Errorf("interval must not be negative")
		}
		if n > int64((100*365*24*time.Hour)/time.Second) {
			return 0, fmt.Errorf("interval is too large")
		}
		return time.Duration(n) * time.Second, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid interval %q: use seconds (86400) or a duration (24h)", s)
	}
	if d < 0 {
		return 0, fmt.Errorf("interval must not be negative")
	}
	return d, nil
}

// minRuleProviderInterval keeps a misconfigured interval from hammering the
// source.
const minRuleProviderInterval = time.Minute

// Provider converts and validates one rule_provider entry.
func (p RuleProvider) Provider() (ruleset.Provider, error) {
	out := ruleset.Provider{Name: p.Name, URL: strings.TrimSpace(p.Url), Path: strings.TrimSpace(p.Path)}
	if !ruleset.ValidName(p.Name) {
		return out, fmt.Errorf("rule_provider %q: name may only contain letters, digits, '_', '-' and '.', and must not start with '.' or '-'", p.Name)
	}
	switch {
	case out.URL == "" && out.Path == "":
		return out, fmt.Errorf("rule_provider %q: one of url or path is required", p.Name)
	case out.URL != "" && out.Path != "":
		return out, fmt.Errorf("rule_provider %q: url and path are mutually exclusive", p.Name)
	case out.URL != "":
		u, err := url.Parse(out.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return out, fmt.Errorf("rule_provider %q: url must be an http(s) URL", p.Name)
		}
	}
	behavior, err := ruleset.ParseBehavior(p.Behavior)
	if err != nil {
		return out, fmt.Errorf("rule_provider %q: %w", p.Name, err)
	}
	out.Behavior = behavior
	if strings.TrimSpace(p.Format) == "" {
		location := out.URL
		if location == "" {
			location = out.Path
		}
		out.Format = ruleset.InferFormat(location)
	} else if out.Format, err = ruleset.ParseFormat(p.Format); err != nil {
		return out, fmt.Errorf("rule_provider %q: %w", p.Name, err)
	}
	if out.Format == ruleset.FormatMrs && out.Behavior == ruleset.BehaviorClassical {
		return out, fmt.Errorf("rule_provider %q: mrs format supports only domain and ipcidr behavior", p.Name)
	}
	if out.Interval, err = ParseRuleProviderInterval(p.Interval); err != nil {
		return out, fmt.Errorf("rule_provider %q: %w", p.Name, err)
	}
	if out.Interval > 0 && out.Interval < minRuleProviderInterval {
		return out, fmt.Errorf("rule_provider %q: interval must be 0 or at least %v", p.Name, minRuleProviderInterval)
	}
	return out, nil
}

// RuleProviders converts and validates the rule_provider section.
func (c *Config) RuleProviders() ([]ruleset.Provider, error) {
	if c == nil || len(c.RuleProvider) == 0 {
		return nil, nil
	}
	out := make([]ruleset.Provider, 0, len(c.RuleProvider))
	seen := make(map[string]struct{}, len(c.RuleProvider))
	for _, p := range c.RuleProvider {
		if _, dup := seen[p.Name]; dup {
			return nil, fmt.Errorf("rule_provider %q is defined twice", p.Name)
		}
		seen[p.Name] = struct{}{}
		provider, err := p.Provider()
		if err != nil {
			return nil, err
		}
		out = append(out, provider)
	}
	return out, nil
}

func patchRuleProviders(params *Config) error {
	_, err := params.RuleProviders()
	return err
}
