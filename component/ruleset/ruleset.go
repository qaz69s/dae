/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

// Package ruleset parses mihomo rule-set (rule-provider) payloads into
// dae routing entries.
//
// A rule set has a behavior (domain, ipcidr, classical) and a format (mrs,
// yaml, text). Every entry is translated into one Rule that names the dae
// routing function it belongs to and the parameter it becomes, so the
// routing optimizer can splice it into a rule exactly like a geosite or
// geoip expansion.
package ruleset

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/daeuniverse/dae/common/consts"
	"gopkg.in/yaml.v3"
)

// Behavior is the mihomo rule-provider behavior.
type Behavior string

const (
	BehaviorDomain    Behavior = "domain"
	BehaviorIPCIDR    Behavior = "ipcidr"
	BehaviorClassical Behavior = "classical"
)

// Format is the mihomo rule-provider payload format.
type Format string

const (
	FormatMrs  Format = "mrs"
	FormatYaml Format = "yaml"
	FormatText Format = "text"
)

// ParseBehavior validates a behavior name.
func ParseBehavior(s string) (Behavior, error) {
	switch b := Behavior(strings.ToLower(strings.TrimSpace(s))); b {
	case BehaviorDomain, BehaviorIPCIDR, BehaviorClassical:
		return b, nil
	default:
		return "", fmt.Errorf("unknown behavior %q (want domain, ipcidr or classical)", s)
	}
}

// ParseFormat validates a format name. "yml" and "txt" are accepted as aliases.
func ParseFormat(s string) (Format, error) {
	switch f := strings.ToLower(strings.TrimSpace(s)); f {
	case "mrs":
		return FormatMrs, nil
	case "yaml", "yml":
		return FormatYaml, nil
	case "text", "txt", "list":
		return FormatText, nil
	default:
		return "", fmt.Errorf("unknown format %q (want mrs, yaml or text)", s)
	}
}

// InferFormat guesses a format from a URL or file path extension: .mrs is mrs,
// .yaml/.yml is yaml, anything else is text.
func InferFormat(location string) Format {
	location = strings.ToLower(location)
	if i := strings.IndexAny(location, "?#"); i >= 0 {
		location = location[:i]
	}
	switch {
	case strings.HasSuffix(location, ".mrs"):
		return FormatMrs
	case strings.HasSuffix(location, ".yaml"), strings.HasSuffix(location, ".yml"):
		return FormatYaml
	default:
		return FormatText
	}
}

// Function names a Rule can carry. They are dae routing function names.
const (
	FuncDomain      = consts.Function_Domain
	FuncIP          = consts.Function_Ip
	FuncSourceIP    = consts.Function_SourceIp
	FuncPort        = consts.Function_Port
	FuncSourcePort  = consts.Function_SourcePort
	FuncProcessName = consts.Function_ProcessName
	FuncL4Proto     = consts.Function_L4Proto
	FuncDscp        = consts.Function_Dscp
)

// Rule is one rule-set entry lowered to a dae routing function parameter.
// Func is the dae function name; Key and Val are the parameter, e.g.
// {domain, suffix, example.com} or {ip, "", 1.0.0.0/24}.
type Rule struct {
	Func string
	Key  string
	Val  string
}

// RuleSet is a parsed rule provider.
type RuleSet struct {
	Name     string
	Behavior Behavior
	// Rules keeps the provider's order. For domain behavior every rule is a
	// domain rule, for ipcidr every rule is an ip rule.
	Rules []Rule
	// Skipped counts classical entries whose type dae cannot express, by
	// type. Invalid entries of a supported type are counted under "INVALID".
	Skipped map[string]int
	// Digest is the sha256 of the raw payload the set was parsed from.
	Digest string
}

// Len is the number of usable entries.
func (s *RuleSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.Rules)
}

// SkippedSummary renders Skipped as "N entries (TYPE xN, ...)" or "".
func (s *RuleSet) SkippedSummary() string {
	if s == nil || len(s.Skipped) == 0 {
		return ""
	}
	types := make([]string, 0, len(s.Skipped))
	total := 0
	for t, n := range s.Skipped {
		types = append(types, t)
		total += n
	}
	sort.Strings(types)
	parts := make([]string, 0, len(types))
	for _, t := range types {
		parts = append(parts, fmt.Sprintf("%s x%d", t, s.Skipped[t]))
	}
	return fmt.Sprintf("%d entries (%s)", total, strings.Join(parts, ", "))
}

// Parse decodes a raw payload of the given behavior and format.
func Parse(name string, data []byte, behavior Behavior, format Format) (*RuleSet, error) {
	set := &RuleSet{Name: name, Behavior: behavior}
	sum := sha256.Sum256(data)
	set.Digest = hex.EncodeToString(sum[:])

	if format == FormatMrs {
		if behavior == BehaviorClassical {
			return nil, fmt.Errorf("mrs format does not support classical behavior")
		}
		if err := decodeMrs(data, behavior, set); err != nil {
			return nil, fmt.Errorf("decode mrs: %w", err)
		}
		if behavior == BehaviorDomain {
			set.Rules = compactDomainRules(set.Rules)
		}
		return set, nil
	}

	var entries []string
	switch format {
	case FormatYaml:
		var doc struct {
			Payload []string `yaml:"payload"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("decode yaml: %w", err)
		}
		entries = doc.Payload
	case FormatText:
		entries = splitTextLines(data)
	default:
		return nil, fmt.Errorf("unsupported format %q", format)
	}

	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		switch behavior {
		case BehaviorDomain:
			if r, ok := domainPatternRule(entry); ok {
				set.Rules = append(set.Rules, r)
			} else {
				set.skip("INVALID")
			}
		case BehaviorIPCIDR:
			if r, ok := cidrRule(FuncIP, entry); ok {
				set.Rules = append(set.Rules, r)
			} else {
				set.skip("INVALID")
			}
		case BehaviorClassical:
			set.addClassical(entry)
		default:
			return nil, fmt.Errorf("unsupported behavior %q", behavior)
		}
	}
	if behavior == BehaviorDomain {
		set.Rules = compactDomainRules(set.Rules)
	}
	return set, nil
}

func splitTextLines(data []byte) []string {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	lines := strings.Split(string(data), "\n")
	out := lines[:0]
	for _, line := range lines {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func (s *RuleSet) skip(typ string) {
	if s.Skipped == nil {
		s.Skipped = make(map[string]int)
	}
	s.Skipped[typ]++
}

// domainPatternRule lowers a mihomo domain pattern:
//
//	example.com     exact domain              -> full:example.com
//	+.example.com   domain and subdomains     -> suffix:example.com
//	.example.com    subdomains only           -> suffix:.example.com
//	*.example.com   "*" is one label          -> regex
func domainPatternRule(pattern string) (Rule, bool) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	p = strings.TrimSuffix(p, ".")
	if p == "" || strings.ContainsAny(p, "/ \t") {
		return Rule{}, false
	}
	if strings.Contains(p, "*") {
		re, ok := wildcardRegex(p)
		if !ok {
			return Rule{}, false
		}
		return Rule{Func: FuncDomain, Key: string(consts.RoutingDomainKey_Regex), Val: re}, true
	}
	switch {
	case strings.HasPrefix(p, "+."):
		rest := p[2:]
		if !validDomainBody(rest) {
			return Rule{}, false
		}
		return Rule{Func: FuncDomain, Key: string(consts.RoutingDomainKey_Suffix), Val: rest}, true
	case strings.HasPrefix(p, "."):
		if !validDomainBody(p[1:]) {
			return Rule{}, false
		}
		return Rule{Func: FuncDomain, Key: string(consts.RoutingDomainKey_Suffix), Val: p}, true
	default:
		if !validDomainBody(p) {
			return Rule{}, false
		}
		return Rule{Func: FuncDomain, Key: string(consts.RoutingDomainKey_Full), Val: p}, true
	}
}

func validDomainBody(s string) bool {
	if s == "" || strings.HasPrefix(s, ".") || strings.Contains(s, "..") || strings.ContainsAny(s, "+*") {
		return false
	}
	return true
}

// wildcardRegex renders a pattern whose labels may be "*" (exactly one label)
// as an anchored regular expression, honoring a "+." or "." prefix.
func wildcardRegex(p string) (string, bool) {
	var b strings.Builder
	b.WriteString("^")
	switch {
	case strings.HasPrefix(p, "+."):
		b.WriteString(`(?:.+\.)?`)
		p = p[2:]
	case strings.HasPrefix(p, "."):
		b.WriteString(`.+\.`)
		p = p[1:]
	}
	if p == "" {
		return "", false
	}
	labels := strings.Split(p, ".")
	for i, label := range labels {
		if label == "" || strings.Contains(label, "+") {
			return "", false
		}
		if i > 0 {
			b.WriteString(`\.`)
		}
		if label == "*" {
			b.WriteString(`[^.]+`)
			continue
		}
		b.WriteString(regexp.QuoteMeta(label))
	}
	b.WriteString("$")
	return b.String(), true
}

// compactDomainRules folds "full:x" + "suffix:.x" into "suffix:x", drops
// entries a "suffix:x" already covers, and drops duplicates. Order is irrelevant inside one domain() function.
func compactDomainRules(rules []Rule) []Rule {
	if len(rules) == 0 {
		return rules
	}
	full := make(map[string]struct{})
	sub := make(map[string]struct{})
	suffix := make(map[string]struct{})
	for _, r := range rules {
		if r.Func != FuncDomain {
			continue
		}
		switch r.Key {
		case string(consts.RoutingDomainKey_Full):
			full[r.Val] = struct{}{}
		case string(consts.RoutingDomainKey_Suffix):
			if strings.HasPrefix(r.Val, ".") {
				sub[r.Val[1:]] = struct{}{}
			} else {
				suffix[r.Val] = struct{}{}
			}
		}
	}
	suffixRule := func(v string) Rule {
		return Rule{Func: FuncDomain, Key: string(consts.RoutingDomainKey_Suffix), Val: v}
	}
	seen := make(map[Rule]struct{}, len(rules))
	out := rules[:0]
	for _, r := range rules {
		if r.Func == FuncDomain {
			switch r.Key {
			case string(consts.RoutingDomainKey_Full):
				_, hasSub := sub[r.Val]
				_, hasSuffix := suffix[r.Val]
				if hasSub || hasSuffix {
					r = suffixRule(r.Val)
				}
			case string(consts.RoutingDomainKey_Suffix):
				if strings.HasPrefix(r.Val, ".") {
					_, hasFull := full[r.Val[1:]]
					_, hasSuffix := suffix[r.Val[1:]]
					if hasFull || hasSuffix {
						r = suffixRule(r.Val[1:])
					}
				}
			}
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	return out
}

func cidrRule(fn string, value string) (Rule, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return Rule{}, false
	}
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return Rule{}, false
		}
		return Rule{Func: fn, Val: prefix.Masked().String()}, true
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return Rule{}, false
	}
	addr = addr.Unmap()
	return Rule{Func: fn, Val: netip.PrefixFrom(addr, addr.BitLen()).String()}, true
}

// Classical entry types dae can express.
var classicalSupported = map[string]struct{}{
	"DOMAIN": {}, "DOMAIN-SUFFIX": {}, "DOMAIN-KEYWORD": {}, "DOMAIN-REGEX": {}, "DOMAIN-WILDCARD": {},
	"GEOSITE": {}, "GEOIP": {},
	"IP-CIDR": {}, "IP-CIDR6": {}, "SRC-IP-CIDR": {},
	"DST-PORT": {}, "SRC-PORT": {},
	"PROCESS-NAME": {}, "NETWORK": {}, "DSCP": {},
}

// ClassicalSupportedTypes lists the classical entry types that are lowered.
func ClassicalSupportedTypes() []string {
	out := make([]string, 0, len(classicalSupported))
	for t := range classicalSupported {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func (s *RuleSet) addClassical(entry string) {
	fields := strings.Split(entry, ",")
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	typ := strings.ToUpper(fields[0])
	if _, ok := classicalSupported[typ]; !ok {
		if typ == "" {
			typ = "INVALID"
		}
		s.skip(typ)
		return
	}
	if len(fields) < 2 || fields[1] == "" {
		s.skip("INVALID")
		return
	}
	value := fields[1]
	add := func(r Rule) { s.Rules = append(s.Rules, r) }
	switch typ {
	case "DOMAIN":
		add(Rule{Func: FuncDomain, Key: string(consts.RoutingDomainKey_Full), Val: strings.ToLower(value)})
	case "DOMAIN-SUFFIX":
		add(Rule{Func: FuncDomain, Key: string(consts.RoutingDomainKey_Suffix), Val: strings.TrimPrefix(strings.ToLower(value), ".")})
	case "DOMAIN-KEYWORD":
		add(Rule{Func: FuncDomain, Key: string(consts.RoutingDomainKey_Keyword), Val: strings.ToLower(value)})
	case "DOMAIN-REGEX":
		if _, err := regexp.Compile(value); err != nil {
			s.skip("INVALID")
			return
		}
		add(Rule{Func: FuncDomain, Key: string(consts.RoutingDomainKey_Regex), Val: value})
	case "DOMAIN-WILDCARD":
		r, ok := domainPatternRule(value)
		if !ok {
			s.skip("INVALID")
			return
		}
		add(r)
	case "GEOSITE":
		add(Rule{Func: FuncDomain, Key: "geosite", Val: strings.ToLower(value)})
	case "GEOIP":
		add(Rule{Func: FuncIP, Key: "geoip", Val: strings.ToLower(value)})
	case "IP-CIDR", "IP-CIDR6":
		r, ok := cidrRule(FuncIP, value)
		if !ok {
			s.skip("INVALID")
			return
		}
		add(r)
	case "SRC-IP-CIDR":
		r, ok := cidrRule(FuncSourceIP, value)
		if !ok {
			s.skip("INVALID")
			return
		}
		add(r)
	case "DST-PORT", "SRC-PORT":
		fn := FuncPort
		if typ == "SRC-PORT" {
			fn = FuncSourcePort
		}
		for _, part := range strings.Split(value, "/") {
			part = strings.TrimSpace(part)
			if !validPortRange(part) {
				s.skip("INVALID")
				continue
			}
			add(Rule{Func: fn, Val: part})
		}
	case "PROCESS-NAME":
		add(Rule{Func: FuncProcessName, Val: value})
	case "NETWORK":
		switch v := strings.ToLower(value); v {
		case "tcp", "udp":
			add(Rule{Func: FuncL4Proto, Val: v})
		default:
			s.skip("INVALID")
		}
	case "DSCP":
		if !validUint(value, 63) {
			s.skip("INVALID")
			return
		}
		add(Rule{Func: FuncDscp, Val: value})
	}
}

func validUint(s string, maxV int) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n <= maxV
}

func validPortRange(s string) bool {
	lo, hi, isRange := strings.Cut(s, "-")
	if !validUint(lo, 65535) {
		return false
	}
	if isRange && !validUint(hi, 65535) {
		return false
	}
	return true
}
