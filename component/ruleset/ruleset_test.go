/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ruleset

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func ruleStrings(rs *RuleSet) []string {
	out := make([]string, 0, len(rs.Rules))
	for _, r := range rs.Rules {
		out = append(out, r.Func+"|"+r.Key+"|"+r.Val)
	}
	sort.Strings(out)
	return out
}

// The .mrs fixtures are MetaCubeX/meta-rules-dat builds; the .list/.yaml files
// are the text versions published next to them. Decoding the binary set must
// give exactly the entries the text version lowers to.
func TestMrsDomainMatchesTextVersion(t *testing.T) {
	for _, name := range []string{"geosite-telegram", "geosite-google"} {
		t.Run(name, func(t *testing.T) {
			fromMrs, err := Parse(name, mustRead(t, name+".mrs"), BehaviorDomain, FormatMrs)
			if err != nil {
				t.Fatal(err)
			}
			fromText, err := Parse(name, mustRead(t, name+".list"), BehaviorDomain, FormatText)
			if err != nil {
				t.Fatal(err)
			}
			if fromMrs.Len() == 0 {
				t.Fatal("no entries decoded")
			}
			if len(fromMrs.Skipped) != 0 || len(fromText.Skipped) != 0 {
				t.Fatalf("unexpected skipped entries: mrs=%v text=%v", fromMrs.Skipped, fromText.Skipped)
			}
			a, b := ruleStrings(fromMrs), ruleStrings(fromText)
			if !slices.Equal(a, b) {
				t.Fatalf("mrs and text differ: mrs=%d entries text=%d entries\nfirst mrs: %v\nfirst text: %v", len(a), len(b), a[:min(5, len(a))], b[:min(5, len(b))])
			}
		})
	}
}

func TestMrsDomainTelegramContent(t *testing.T) {
	rs, err := Parse("tg", mustRead(t, "geosite-telegram.mrs"), BehaviorDomain, FormatMrs)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rs.Rules, Rule{Func: FuncDomain, Key: "suffix", Val: "telegram.org"}) {
		t.Fatalf("suffix:telegram.org missing from %v", rs.Rules)
	}
	yml, err := Parse("tg", mustRead(t, "geosite-telegram.yaml"), BehaviorDomain, FormatYaml)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ruleStrings(rs), ruleStrings(yml)) {
		t.Fatal("mrs and yaml differ")
	}
}

func TestMrsIPCIDRMatchesTextVersion(t *testing.T) {
	fromMrs, err := Parse("tg", mustRead(t, "geoip-telegram.mrs"), BehaviorIPCIDR, FormatMrs)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		file   string
		format Format
	}{{"geoip-telegram.list", FormatText}, {"geoip-telegram.yaml", FormatYaml}} {
		other, err := Parse("tg", mustRead(t, f.file), BehaviorIPCIDR, f.format)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ruleStrings(fromMrs), ruleStrings(other)) {
			t.Fatalf("%s: mrs=%v other=%v", f.file, ruleStrings(fromMrs), ruleStrings(other))
		}
	}
	if !slices.Contains(fromMrs.Rules, Rule{Func: FuncIP, Val: "91.108.4.0/22"}) ||
		!slices.Contains(fromMrs.Rules, Rule{Func: FuncIP, Val: "2001:67c:4e8::/48"}) {
		t.Fatalf("expected prefixes missing: %v", fromMrs.Rules)
	}
}

func TestMrsRejectsWrongBehaviorAndGarbage(t *testing.T) {
	if _, err := Parse("x", mustRead(t, "geoip-telegram.mrs"), BehaviorDomain, FormatMrs); err == nil {
		t.Fatal("behavior mismatch accepted")
	}
	if _, err := Parse("x", []byte("not zstd"), BehaviorDomain, FormatMrs); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := Parse("x", mustRead(t, "geosite-telegram.mrs"), BehaviorClassical, FormatMrs); err == nil {
		t.Fatal("classical mrs accepted")
	}
	// Valid zstd, valid header, truncated payload.
	var buf bytes.Buffer
	enc, _ := zstd.NewWriter(&buf)
	_, _ = enc.Write([]byte{'M', 'R', 'S', 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x7f})
	_ = enc.Close()
	if _, err := Parse("x", buf.Bytes(), BehaviorDomain, FormatMrs); err == nil {
		t.Fatal("truncated payload accepted")
	}
}

func TestDomainPatterns(t *testing.T) {
	data := []byte(`# comment
example.com
+.suffix.com
.sub.only.com
*.one.label.com
+.*.mixed.org
UPPER.Case.NET.

bad/slash.com
`)
	rs, err := Parse("d", data, BehaviorDomain, FormatText)
	if err != nil {
		t.Fatal(err)
	}
	want := []Rule{
		{FuncDomain, "full", "example.com"},
		{FuncDomain, "suffix", "suffix.com"},
		{FuncDomain, "suffix", ".sub.only.com"},
		{FuncDomain, "regex", `^[^.]+\.one\.label\.com$`},
		{FuncDomain, "regex", `^(?:.+\.)?[^.]+\.mixed\.org$`},
		{FuncDomain, "full", "upper.case.net"},
	}
	if !slices.Equal(rs.Rules, want) {
		t.Fatalf("got %v\nwant %v", rs.Rules, want)
	}
	if rs.Skipped["INVALID"] != 1 {
		t.Fatalf("skipped = %v", rs.Skipped)
	}
}

func TestDomainCompactFullAndSubdomains(t *testing.T) {
	rs, err := Parse("d", []byte("a.com\n.a.com\n.b.com\na.com\n"), BehaviorDomain, FormatText)
	if err != nil {
		t.Fatal(err)
	}
	want := []Rule{{FuncDomain, "suffix", "a.com"}, {FuncDomain, "suffix", ".b.com"}}
	if !slices.Equal(rs.Rules, want) {
		t.Fatalf("got %v", rs.Rules)
	}
}

func TestIPCIDRText(t *testing.T) {
	rs, err := Parse("i", []byte("1.2.3.4\n10.0.0.1/8\n::1\nnope\n"), BehaviorIPCIDR, FormatText)
	if err != nil {
		t.Fatal(err)
	}
	want := []Rule{{FuncIP, "", "1.2.3.4/32"}, {FuncIP, "", "10.0.0.0/8"}, {FuncIP, "", "::1/128"}}
	if !slices.Equal(rs.Rules, want) {
		t.Fatalf("got %v", rs.Rules)
	}
	if rs.Skipped["INVALID"] != 1 {
		t.Fatalf("skipped = %v", rs.Skipped)
	}
}

func TestClassicalYaml(t *testing.T) {
	data := []byte(`payload:
  - DOMAIN,full.example.com
  - DOMAIN-SUFFIX,suffix.example.com
  - DOMAIN-KEYWORD,kw
  - DOMAIN-REGEX,^re\.example\.com$
  - DOMAIN-WILDCARD,*.wild.com
  - IP-CIDR,1.1.1.0/24,no-resolve
  - IP-CIDR6,2001:db8::/32
  - SRC-IP-CIDR,192.168.1.0/24
  - DST-PORT,443
  - SRC-PORT,1000-2000
  - PROCESS-NAME,curl
  - NETWORK,UDP
  - GEOIP,CN
  - GEOSITE,google
  - DSCP,46
  - PROCESS-PATH,/usr/bin/curl
  - IP-ASN,13335
  - IP-ASN,15169
  - AND,((NETWORK,UDP),(DST-PORT,443))
  - DOMAIN-REGEX,(bad
`)
	rs, err := Parse("c", data, BehaviorClassical, FormatYaml)
	if err != nil {
		t.Fatal(err)
	}
	want := []Rule{
		{FuncDomain, "full", "full.example.com"},
		{FuncDomain, "suffix", "suffix.example.com"},
		{FuncDomain, "keyword", "kw"},
		{FuncDomain, "regex", `^re\.example\.com$`},
		{FuncDomain, "regex", `^[^.]+\.wild\.com$`},
		{FuncIP, "", "1.1.1.0/24"},
		{FuncIP, "", "2001:db8::/32"},
		{FuncSourceIP, "", "192.168.1.0/24"},
		{FuncPort, "", "443"},
		{FuncSourcePort, "", "1000-2000"},
		{FuncProcessName, "", "curl"},
		{FuncL4Proto, "", "udp"},
		{FuncIP, "geoip", "cn"},
		{FuncDomain, "geosite", "google"},
		{FuncDscp, "", "46"},
	}
	if !slices.Equal(rs.Rules, want) {
		t.Fatalf("got %v\nwant %v", rs.Rules, want)
	}
	summary := rs.SkippedSummary()
	for _, s := range []string{"5 entries", "AND x1", "IP-ASN x2", "PROCESS-PATH x1", "INVALID x1"} {
		if !strings.Contains(summary, s) {
			t.Fatalf("summary %q lacks %q", summary, s)
		}
	}
}

func TestClassicalText(t *testing.T) {
	rs, err := Parse("c", []byte("DOMAIN-SUFFIX,a.com\r\nDST-PORT,80/8080\n# x\n"), BehaviorClassical, FormatText)
	if err != nil {
		t.Fatal(err)
	}
	want := []Rule{{FuncDomain, "suffix", "a.com"}, {FuncPort, "", "80"}, {FuncPort, "", "8080"}}
	if !slices.Equal(rs.Rules, want) {
		t.Fatalf("got %v", rs.Rules)
	}
}

func TestRangePrefixes(t *testing.T) {
	cases := []struct {
		from, to string
		want     []string
	}{
		{"10.0.0.0", "10.0.0.255", []string{"10.0.0.0/24"}},
		{"10.0.0.1", "10.0.0.6", []string{"10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"}},
		{"0.0.0.0", "255.255.255.255", []string{"0.0.0.0/0"}},
		{"255.255.255.254", "255.255.255.255", []string{"255.255.255.254/31"}},
		{"2001:db8::", "2001:db8::ffff", []string{"2001:db8::/112"}},
	}
	for _, c := range cases {
		got, err := rangePrefixes(netip.MustParseAddr(c.from), netip.MustParseAddr(c.to))
		if err != nil {
			t.Fatal(err)
		}
		var s []string
		for _, p := range got {
			s = append(s, p.String())
		}
		if !slices.Equal(s, c.want) {
			t.Fatalf("%s-%s: got %v want %v", c.from, c.to, s, c.want)
		}
	}
}

func TestParseNames(t *testing.T) {
	if _, err := ParseBehavior("IPCIDR"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseBehavior("geo"); err == nil {
		t.Fatal("bad behavior accepted")
	}
	if f, _ := ParseFormat("yml"); f != FormatYaml {
		t.Fatal(f)
	}
	if InferFormat("https://x/y/cn.mrs?token=1") != FormatMrs || InferFormat("/a/b.yaml") != FormatYaml || InferFormat("/a/b.list") != FormatText {
		t.Fatal("InferFormat")
	}
	if !ValidName("cn_1.x-y") || ValidName("../x") || ValidName("") {
		t.Fatal("ValidName")
	}
}
