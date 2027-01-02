/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

// Package fakeip implements the address pool behind the fakeip:// DNS
// upstream: it hands out addresses from a reserved range to the domains that
// DNS routing sends to that upstream, and maps them back to the domain when a
// connection to one of them arrives.
//
// Pools live in a process-wide registry, not in a control plane, so the
// mappings survive `dae reload`: connections opened before the reload, and
// clients that still hold an answer from the old generation, keep resolving
// to the right domain.
package fakeip

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultInet4Range is the IPv4 benchmark range (RFC 2544), the range
	// other fake-ip implementations use; it is never routed on the Internet.
	DefaultInet4Range = "198.18.0.0/15"
	// DefaultTTL is the TTL of synthesized answers, in seconds. It is kept
	// short so clients come back to dae, which refreshes the mapping, instead
	// of holding an address whose mapping could have been recycled.
	DefaultTTL uint32 = 1
	// MaxTTL bounds the ttl option. A long TTL lets a client hold an address
	// longer than the pool promises to keep its mapping.
	MaxTTL uint32 = 3600

	// reservedHead skips the network address and the first host (often a
	// gateway) of the range; the last address (broadcast for IPv4) is never
	// handed out either.
	reservedHead = 2
	reservedTail = 1

	// MaxEntries caps one pool. Each entry holds a domain, so the cap bounds
	// memory even for a huge configured range; once full, the least recently
	// used mapping is recycled.
	MaxEntries = 1 << 18

	// realAddrTTL is how long a resolved real address of a mapped domain is
	// reused for direct connections before it is resolved again.
	realAddrTTL = 60 * time.Second
)

// Config is the parsed form of a fakeip:// upstream.
//
//	fakeip://<any host>[:port][?inet4_range=198.18.0.0/15&inet6_range=fc00::/18&ttl=1]
//
// The host and port are ignored: nothing is dialed.
type Config struct {
	Inet4Range netip.Prefix
	// Inet6Range is optional. When it is not set, AAAA queries get an empty
	// NOERROR answer, so clients fall back to the fake IPv4 address.
	Inet6Range netip.Prefix
	TTL        uint32
}

// ParseURL parses and validates the options of a fakeip:// upstream.
func ParseURL(u *url.URL) (Config, error) {
	cfg := Config{TTL: DefaultTTL}
	q := u.Query()
	for key := range q {
		switch key {
		case "inet4_range", "inet6_range", "ttl":
		default:
			return Config{}, fmt.Errorf("fakeip: unknown option %q (supported: inet4_range, inet6_range, ttl)", key)
		}
	}
	v4 := q.Get("inet4_range")
	if v4 == "" {
		v4 = DefaultInet4Range
	}
	p4, err := netip.ParsePrefix(v4)
	if err != nil {
		return Config{}, fmt.Errorf("fakeip: bad inet4_range %q: %w", v4, err)
	}
	if !p4.Addr().Is4() {
		return Config{}, fmt.Errorf("fakeip: inet4_range %q is not an IPv4 prefix", v4)
	}
	cfg.Inet4Range = p4.Masked()
	if v6 := q.Get("inet6_range"); v6 != "" {
		p6, err := netip.ParsePrefix(v6)
		if err != nil {
			return Config{}, fmt.Errorf("fakeip: bad inet6_range %q: %w", v6, err)
		}
		if !p6.Addr().Is6() || p6.Addr().Is4In6() {
			return Config{}, fmt.Errorf("fakeip: inet6_range %q is not an IPv6 prefix", v6)
		}
		cfg.Inet6Range = p6.Masked()
	}
	if t := q.Get("ttl"); t != "" {
		ttl, err := strconv.ParseUint(t, 10, 32)
		if err != nil || ttl == 0 || ttl > uint64(MaxTTL) {
			return Config{}, fmt.Errorf("fakeip: ttl must be an integer in [1, %d], got %q", MaxTTL, t)
		}
		cfg.TTL = uint32(ttl)
	}
	if cfg.capacity() < 1 {
		return Config{}, fmt.Errorf("fakeip: range %v is too small", cfg.Inet4Range)
	}
	return cfg, nil
}

// Key identifies the address space of a config. Configs with the same key
// share one pool; the TTL is not part of it.
func (c Config) Key() string {
	if c.Inet6Range.IsValid() {
		return c.Inet4Range.String() + "," + c.Inet6Range.String()
	}
	return c.Inet4Range.String()
}

// Prefixes returns the ranges the config hands addresses out of.
func (c Config) Prefixes() []netip.Prefix {
	out := []netip.Prefix{c.Inet4Range}
	if c.Inet6Range.IsValid() {
		out = append(out, c.Inet6Range)
	}
	return out
}

func usableHosts(p netip.Prefix) uint64 {
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits >= 63 {
		return MaxEntries
	}
	size := uint64(1) << hostBits
	if size <= reservedHead+reservedTail {
		return 0
	}
	return size - reservedHead - reservedTail
}

// capacity is the number of domains the pool can map at once. IPv4 and
// IPv6 addresses share one index, so the smaller range decides.
func (c Config) capacity() uint32 {
	n := usableHosts(c.Inet4Range)
	if c.Inet6Range.IsValid() {
		n = min(n, usableHosts(c.Inet6Range))
	}
	return uint32(min(n, MaxEntries))
}

type entry struct {
	domain string
	index  uint32

	// LRU list, most recently used at the head.
	prev, next *entry

	// Cached real addresses for direct connections.
	real4, real6  netip.Addr
	realExpiresAt time.Time
}

// Pool maps domains to fake addresses. It is safe for concurrent use.
//
// Mappings are not dropped on a timer: a client may keep an answer (and a
// connection) far longer than any TTL, and an expired mapping would turn
// that connection into a dial to an unroutable fake address. Instead the
// pool recycles the least recently used mapping only when every address is
// taken. Lookups by address and repeated queries both refresh a mapping.
type Pool struct {
	cfg Config

	base4    netip.Addr
	base6    netip.Addr
	capacity uint32

	mu       sync.Mutex
	ttl      uint32
	byDomain map[string]*entry
	byIndex  map[uint32]*entry
	head     *entry
	tail     *entry
	next     uint32 // next index never handed out
	evicted  uint64
}

func newPool(cfg Config) *Pool {
	p := &Pool{
		cfg:      cfg,
		base4:    addrAdd(cfg.Inet4Range.Addr(), reservedHead),
		capacity: cfg.capacity(),
		ttl:      cfg.TTL,
		byDomain: make(map[string]*entry),
		byIndex:  make(map[uint32]*entry),
	}
	if cfg.Inet6Range.IsValid() {
		p.base6 = addrAdd(cfg.Inet6Range.Addr(), reservedHead)
	}
	return p
}

// Config returns the config the pool was created with, with the TTL most
// recently applied.
func (p *Pool) Config() Config {
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := p.cfg
	cfg.TTL = p.ttl
	return cfg
}

// TTL is the TTL of synthesized answers.
func (p *Pool) TTL() uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ttl
}

func (p *Pool) setTTL(ttl uint32) {
	p.mu.Lock()
	p.ttl = ttl
	p.mu.Unlock()
}

// HasInet6 reports whether AAAA queries get fake addresses.
func (p *Pool) HasInet6() bool { return p.base6.IsValid() }

// Contains reports whether addr lies in one of the pool's ranges.
func (p *Pool) Contains(addr netip.Addr) bool {
	addr = addr.Unmap()
	if p.cfg.Inet4Range.Contains(addr) {
		return true
	}
	return p.cfg.Inet6Range.IsValid() && p.cfg.Inet6Range.Contains(addr)
}

// NormalizeDomain lowercases a domain and drops the trailing dot, so
// "Example.COM." and "example.com" share one mapping.
func NormalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".")
}

// Allocate returns the fake addresses of domain, mapping it first if needed.
// addr6 is invalid when the pool has no IPv6 range.
func (p *Pool) Allocate(domain string) (addr4, addr6 netip.Addr) {
	domain = NormalizeDomain(domain)
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byDomain[domain]
	if ok {
		p.moveToFront(e)
		return p.addrsOf(e.index)
	}
	var index uint32
	if p.next < p.capacity {
		index = p.next
		p.next++
		e = &entry{domain: domain, index: index}
	} else {
		// Pool full: recycle the least recently used mapping.
		e = p.tail
		p.unlink(e)
		delete(p.byDomain, e.domain)
		p.evicted++
		index = e.index
		*e = entry{domain: domain, index: index}
	}
	p.byDomain[domain] = e
	p.byIndex[index] = e
	p.pushFront(e)
	return p.addrsOf(index)
}

// Lookup returns the domain mapped to addr, refreshing the mapping.
func (p *Pool) Lookup(addr netip.Addr) (string, bool) {
	index, ok := p.indexOf(addr)
	if !ok {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byIndex[index]
	if !ok {
		return "", false
	}
	p.moveToFront(e)
	return e.domain, true
}

// CachedRealAddrs returns the real addresses last stored for domain while
// they are fresh.
func (p *Pool) CachedRealAddrs(domain string, now time.Time) (addr4, addr6 netip.Addr, ok bool) {
	domain = NormalizeDomain(domain)
	p.mu.Lock()
	defer p.mu.Unlock()
	e, exists := p.byDomain[domain]
	if !exists || now.After(e.realExpiresAt) {
		return netip.Addr{}, netip.Addr{}, false
	}
	return e.real4, e.real6, e.real4.IsValid() || e.real6.IsValid()
}

// StoreRealAddrs caches the real addresses of a mapped domain. Addresses
// that fall in the pool's own ranges are never stored.
func (p *Pool) StoreRealAddrs(domain string, addr4, addr6 netip.Addr, now time.Time) {
	domain = NormalizeDomain(domain)
	if addr4.IsValid() && p.Contains(addr4) {
		addr4 = netip.Addr{}
	}
	if addr6.IsValid() && p.Contains(addr6) {
		addr6 = netip.Addr{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, exists := p.byDomain[domain]
	if !exists {
		return
	}
	e.real4, e.real6 = addr4, addr6
	e.realExpiresAt = now.Add(realAddrTTL)
}

// Stats reports the pool's capacity, how many domains are mapped and how
// many mappings were recycled because the pool was full.
func (p *Pool) Stats() (capacity, mapped int, evicted uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return int(p.capacity), len(p.byDomain), p.evicted
}

func (p *Pool) indexOf(addr netip.Addr) (uint32, bool) {
	addr = addr.Unmap()
	var base netip.Addr
	switch {
	case p.cfg.Inet4Range.Contains(addr):
		base = p.base4
	case p.cfg.Inet6Range.IsValid() && p.cfg.Inet6Range.Contains(addr):
		base = p.base6
	default:
		return 0, false
	}
	diff, ok := addrDiff(addr, base)
	if !ok || diff >= uint64(p.capacity) {
		return 0, false
	}
	return uint32(diff), true
}

func (p *Pool) addrsOf(index uint32) (addr4, addr6 netip.Addr) {
	addr4 = addrAdd(p.base4, uint64(index))
	if p.base6.IsValid() {
		addr6 = addrAdd(p.base6, uint64(index))
	}
	return addr4, addr6
}

func (p *Pool) pushFront(e *entry) {
	e.prev = nil
	e.next = p.head
	if p.head != nil {
		p.head.prev = e
	}
	p.head = e
	if p.tail == nil {
		p.tail = e
	}
}

func (p *Pool) unlink(e *entry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		p.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		p.tail = e.prev
	}
	e.prev, e.next = nil, nil
}

func (p *Pool) moveToFront(e *entry) {
	if p.head == e {
		return
	}
	p.unlink(e)
	p.pushFront(e)
}

// addrAdd returns addr + n, staying within the address family.
func addrAdd(addr netip.Addr, n uint64) netip.Addr {
	if addr.Is4() {
		b := addr.As4()
		v := uint64(binary.BigEndian.Uint32(b[:])) + n
		binary.BigEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b)
	}
	b := addr.As16()
	x := new(big.Int).SetBytes(b[:])
	x.Add(x, new(big.Int).SetUint64(n))
	out := x.FillBytes(make([]byte, 16))
	return netip.AddrFrom16([16]byte(out))
}

// addrDiff returns addr - base when it is non-negative and fits in 64 bits.
func addrDiff(addr, base netip.Addr) (uint64, bool) {
	if addr.Is4() != base.Is4() {
		return 0, false
	}
	if addr.Is4() {
		a, b := addr.As4(), base.As4()
		av, bv := binary.BigEndian.Uint32(a[:]), binary.BigEndian.Uint32(b[:])
		if av < bv {
			return 0, false
		}
		return uint64(av - bv), true
	}
	a, b := addr.As16(), base.As16()
	ah, al := binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(a[8:])
	bh, bl := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	if ah < bh || (ah == bh && al < bl) {
		return 0, false
	}
	if ah == bh {
		return al - bl, true
	}
	if ah == bh+1 && al < bl {
		return al - bl, true // wraps modulo 2^64 to the right value
	}
	return 0, false
}
