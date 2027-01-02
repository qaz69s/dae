/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package fakeip

import (
	"fmt"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	dnsmessage "github.com/miekg/dns"
)

func mustConfig(t *testing.T, raw string) Config {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseURL(u)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestParseURL(t *testing.T) {
	cfg := mustConfig(t, "fakeip://fakeip")
	if cfg.Inet4Range.String() != DefaultInet4Range || cfg.Inet6Range.IsValid() || cfg.TTL != DefaultTTL {
		t.Fatalf("defaults: %+v", cfg)
	}
	cfg = mustConfig(t, "fakeip://198.18.0.1:53?inet4_range=10.99.0.0/24&inet6_range=fc00::/120&ttl=30")
	if cfg.Inet4Range.String() != "10.99.0.0/24" || cfg.Inet6Range.String() != "fc00::/120" || cfg.TTL != 30 {
		t.Fatalf("options: %+v", cfg)
	}
	if got := cfg.capacity(); got != 253 {
		t.Fatalf("capacity = %d, want 253", got)
	}
	for _, bad := range []string{
		"fakeip://x?inet4_range=fc00::/64",
		"fakeip://x?inet6_range=10.0.0.0/8",
		"fakeip://x?ttl=0",
		"fakeip://x?ttl=99999",
		"fakeip://x?inet4_range=10.0.0.0/31",
		"fakeip://x?range=10.0.0.0/8",
	} {
		u, _ := url.Parse(bad)
		if _, err := ParseURL(u); err == nil {
			t.Errorf("%s: expected an error", bad)
		}
	}
}

func TestAllocateLookupNormalizesDomain(t *testing.T) {
	p := newPool(mustConfig(t, "fakeip://x?inet6_range=fdfe:dcba:9876::/64"))
	a4, a6 := p.Allocate("Example.COM.")
	if a4 != netip.MustParseAddr("198.18.0.2") {
		t.Fatalf("first address = %v", a4)
	}
	if a6 != netip.MustParseAddr("fdfe:dcba:9876::2") {
		t.Fatalf("first v6 address = %v", a6)
	}
	b4, _ := p.Allocate("example.com")
	if a4 != b4 {
		t.Fatalf("case/dot variants got different addresses: %v %v", a4, b4)
	}
	for _, addr := range []netip.Addr{a4, a6, netip.AddrFrom16(a4.As16())} {
		d, ok := p.Lookup(addr)
		if !ok || d != "example.com" {
			t.Fatalf("Lookup(%v) = %q %v", addr, d, ok)
		}
	}
	if _, ok := p.Lookup(netip.MustParseAddr("198.18.0.3")); ok {
		t.Fatal("unallocated address resolved")
	}
	if _, ok := p.Lookup(netip.MustParseAddr("1.1.1.1")); ok {
		t.Fatal("address outside the range resolved")
	}
}

func TestPoolRecyclesLeastRecentlyUsed(t *testing.T) {
	p := newPool(mustConfig(t, "fakeip://x?inet4_range=10.0.0.0/29")) // 8 - 3 = 5 usable
	var addrs []netip.Addr
	for i := range 5 {
		a, _ := p.Allocate(fmt.Sprintf("d%d.test", i))
		addrs = append(addrs, a)
	}
	// Touch d0 by address, the way a connection does, so d1 becomes LRU.
	if d, ok := p.Lookup(addrs[0]); !ok || d != "d0.test" {
		t.Fatalf("lookup d0: %q %v", d, ok)
	}
	a, _ := p.Allocate("new.test")
	if a != addrs[1] {
		t.Fatalf("recycled %v, want d1's %v", a, addrs[1])
	}
	if d, _ := p.Lookup(addrs[1]); d != "new.test" {
		t.Fatalf("recycled address maps to %q", d)
	}
	if d, _ := p.Lookup(addrs[0]); d != "d0.test" {
		t.Fatalf("recently used mapping was lost: %q", d)
	}
	if _, mapped, evicted := p.Stats(); mapped != 5 || evicted != 1 {
		t.Fatalf("stats mapped=%d evicted=%d", mapped, evicted)
	}
	// Never hands out the broadcast address.
	for _, a := range addrs {
		if a == netip.MustParseAddr("10.0.0.7") || a == netip.MustParseAddr("10.0.0.0") || a == netip.MustParseAddr("10.0.0.1") {
			t.Fatalf("reserved address %v handed out", a)
		}
	}
}

func TestRegistrySurvivesReacquire(t *testing.T) {
	resetForTest()
	defer resetForTest()
	cfg := mustConfig(t, "fakeip://x")
	p1 := Acquire(cfg)
	a4, _ := p1.Allocate("keep.test")

	// A reload builds a new config with the same range and a new TTL.
	cfg2 := mustConfig(t, "fakeip://other?ttl=5")
	p2 := Acquire(cfg2)
	if p1 != p2 {
		t.Fatal("same range must reuse the pool across reloads")
	}
	if p2.TTL() != 5 {
		t.Fatalf("ttl not updated: %d", p2.TTL())
	}
	if d, _, fake := Lookup(a4); d != "keep.test" || !fake {
		t.Fatalf("mapping lost across reload: %q %v", d, fake)
	}

	// A disjoint new range keeps the old pool for lookups.
	p3 := Acquire(mustConfig(t, "fakeip://x?inet4_range=100.64.0.0/16"))
	if d, _, _ := Lookup(a4); d != "keep.test" {
		t.Fatalf("retained pool lost its mapping: %q", d)
	}
	b4, _ := p3.Allocate("new.test")
	if d, pool, _ := Lookup(b4); d != "new.test" || pool != p3 {
		t.Fatalf("new pool lookup: %q", d)
	}
	if !IsFake(netip.MustParseAddr("198.18.200.1")) || IsFake(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("IsFake")
	}
	if _, _, fake := Lookup(netip.MustParseAddr("198.18.200.1")); !fake {
		t.Fatal("unmapped address in range must report fake")
	}

	// An overlapping range replaces the old pool.
	Acquire(mustConfig(t, "fakeip://x?inet4_range=198.18.0.0/16"))
	if d, _, _ := Lookup(a4); d != "" {
		t.Fatalf("overlapping pool must replace the old one, got %q", d)
	}
	if len(Prefixes()) != 2 {
		t.Fatalf("prefixes: %v", Prefixes())
	}

	// A reload without fakeip forgets pools that never mapped anything and
	// keeps the ones clients may still hold addresses of.
	empty := Acquire(mustConfig(t, "fakeip://x?inet4_range=10.200.0.0/16"))
	DropUnused(nil)
	for _, p := range pools() {
		if p == empty {
			t.Fatal("unused pool was kept")
		}
	}
	if d, _, _ := Lookup(b4); d != "new.test" {
		t.Fatalf("pool with mappings was dropped: %q", d)
	}
}

func TestConcurrentAllocateLookup(t *testing.T) {
	p := newPool(mustConfig(t, "fakeip://x?inet4_range=10.0.0.0/24"))
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 2000 {
				d := fmt.Sprintf("g%d-%d.test", g, i%400)
				a, _ := p.Allocate(d)
				if got, ok := p.Lookup(a); ok && got != d {
					// Another goroutine may have recycled it; that is fine,
					// but a mapping must always be a domain we handed out.
					if len(got) == 0 {
						t.Errorf("empty domain")
					}
				}
			}
		}()
	}
	wg.Wait()
	capacity, mapped, _ := p.Stats()
	if mapped > capacity {
		t.Fatalf("mapped %d > capacity %d", mapped, capacity)
	}
	// Both indexes stay consistent.
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.byDomain) != len(p.byIndex) {
		t.Fatalf("byDomain %d != byIndex %d", len(p.byDomain), len(p.byIndex))
	}
	for idx, e := range p.byIndex {
		if p.byDomain[e.domain] != e || e.index != idx {
			t.Fatalf("index %d inconsistent", idx)
		}
	}
}

func TestRealAddrCache(t *testing.T) {
	p := newPool(mustConfig(t, "fakeip://x"))
	fake4, _ := p.Allocate("a.test")
	now := time.Now()
	p.StoreRealAddrs("a.test", fake4, netip.MustParseAddr("2001:db8::1"), now)
	r4, r6, ok := p.CachedRealAddrs("A.test.", now)
	if !ok || r4.IsValid() || r6 != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("a fake address must never be cached as real: %v %v %v", r4, r6, ok)
	}
	if _, _, ok := p.CachedRealAddrs("a.test", now.Add(2*realAddrTTL)); ok {
		t.Fatal("stale real address served")
	}
}

func TestAnswer(t *testing.T) {
	p := newPool(mustConfig(t, "fakeip://x?ttl=7"))
	q := new(dnsmessage.Msg)
	q.SetQuestion("www.Example.com.", dnsmessage.TypeA)
	q.SetEdns0(1232, false)
	resp := p.Answer(q)
	if resp.Rcode != dnsmessage.RcodeSuccess || len(resp.Answer) != 1 || resp.Id != q.Id {
		t.Fatalf("A answer: %v", resp)
	}
	a := resp.Answer[0].(*dnsmessage.A)
	if a.Hdr.Ttl != 7 || !netip.MustParsePrefix(DefaultInet4Range).Contains(netip.AddrFrom4([4]byte(a.A.To4()))) {
		t.Fatalf("A record: %v", a)
	}
	if resp.IsEdns0() == nil {
		t.Fatal("EDNS0 not echoed")
	}

	q.SetQuestion("www.example.com.", dnsmessage.TypeAAAA)
	resp = p.Answer(q)
	if resp.Rcode != dnsmessage.RcodeSuccess || len(resp.Answer) != 0 || len(resp.Ns) != 1 {
		t.Fatalf("AAAA without inet6_range must be NODATA with SOA: %v", resp)
	}

	q.SetQuestion("www.example.com.", dnsmessage.TypeHTTPS)
	resp = p.Answer(q)
	if resp.Rcode != dnsmessage.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("other types must be NODATA, not NXDOMAIN: %v", resp)
	}

	rev, _ := dnsmessage.ReverseAddr(a.A.String())
	q.SetQuestion(rev, dnsmessage.TypePTR)
	resp = p.Answer(q)
	if len(resp.Answer) != 1 || resp.Answer[0].(*dnsmessage.PTR).Ptr != "www.example.com." {
		t.Fatalf("PTR: %v", resp)
	}

	p6 := newPool(mustConfig(t, "fakeip://x?inet6_range=fc00::/18"))
	q.SetQuestion("v6.test.", dnsmessage.TypeAAAA)
	resp = p6.Answer(q)
	if len(resp.Answer) != 1 {
		t.Fatalf("AAAA with inet6_range: %v", resp)
	}
	aaaa := resp.Answer[0].(*dnsmessage.AAAA)
	rev, _ = dnsmessage.ReverseAddr(aaaa.AAAA.String())
	q.SetQuestion(rev, dnsmessage.TypePTR)
	resp = p6.Answer(q)
	if len(resp.Answer) != 1 || resp.Answer[0].(*dnsmessage.PTR).Ptr != "v6.test." {
		t.Fatalf("v6 PTR: %v", resp)
	}
}

func TestAddrDiffLarge(t *testing.T) {
	base := netip.MustParseAddr("fc00::ffff:ffff:ffff:fff0")
	addr := addrAdd(base, 0x20)
	if addr != netip.MustParseAddr("fc00:0:0:1::10") {
		t.Fatalf("addrAdd carry: %v", addr)
	}
	if d, ok := addrDiff(addr, base); !ok || d != 0x20 {
		t.Fatalf("addrDiff across 64-bit boundary: %d %v", d, ok)
	}
}
