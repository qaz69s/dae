/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package fakeip

import (
	"net/netip"
	"sync"
	"sync/atomic"
)

// maxRetainedPools bounds how many pools a process keeps. A pool whose range
// left the config stays so that connections and cached answers from before
// the reload still resolve, until newer ranges push it out.
const maxRetainedPools = 8

var registry struct {
	mu    sync.Mutex
	pools []*Pool // most recently acquired first
	// snapshot is a copy of pools for lock-free reads on the connection path.
	snapshot atomic.Pointer[[]*Pool]
}

func publishLocked() {
	snap := append([]*Pool(nil), registry.pools...)
	registry.snapshot.Store(&snap)
}

func pools() []*Pool {
	if p := registry.snapshot.Load(); p != nil {
		return *p
	}
	return nil
}

// Acquire returns the process-wide pool for cfg's ranges, creating it when
// none exists. A config with the same ranges as an earlier generation gets
// the same pool back, with every mapping intact; the TTL is updated in place.
//
// A new pool whose range overlaps a retained one replaces it: two pools
// answering for one address could map it to two domains.
func Acquire(cfg Config) *Pool {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	key := cfg.Key()
	for i, p := range registry.pools {
		if p.cfg.Key() == key {
			p.setTTL(cfg.TTL)
			if i != 0 {
				copy(registry.pools[1:i+1], registry.pools[:i])
				registry.pools[0] = p
				publishLocked()
			}
			return p
		}
	}
	p := newPool(cfg)
	kept := make([]*Pool, 0, len(registry.pools)+1)
	kept = append(kept, p)
	for _, old := range registry.pools {
		if overlaps(old.cfg, cfg) {
			continue
		}
		kept = append(kept, old)
	}
	if len(kept) > maxRetainedPools {
		kept = kept[:maxRetainedPools]
	}
	registry.pools = kept
	publishLocked()
	return p
}

// DropUnused forgets every pool that is not in current and has never mapped
// a domain. A reload that removes or changes a fakeip upstream calls it so an
// unused range stops being taken over by dae; a range that still has
// mappings is kept, because clients may hold its addresses.
func DropUnused(current []*Pool) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	keep := make(map[*Pool]struct{}, len(current))
	for _, p := range current {
		keep[p] = struct{}{}
	}
	kept := registry.pools[:0:0]
	for _, p := range registry.pools {
		if _, ok := keep[p]; ok {
			kept = append(kept, p)
			continue
		}
		if _, mapped, _ := p.Stats(); mapped > 0 {
			kept = append(kept, p)
		}
	}
	if len(kept) != len(registry.pools) {
		registry.pools = kept
		publishLocked()
	}
}

func overlaps(a, b Config) bool {
	for _, pa := range a.Prefixes() {
		for _, pb := range b.Prefixes() {
			if pa.Overlaps(pb) {
				return true
			}
		}
	}
	return false
}

// Enabled reports whether any fake-ip pool exists in this process.
func Enabled() bool { return len(pools()) > 0 }

// IsFake reports whether addr lies in the range of any pool, mapped or not.
func IsFake(addr netip.Addr) bool {
	for _, p := range pools() {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Lookup returns the domain mapped to a fake address and the pool that owns
// it. fake reports whether addr is in any pool's range at all, so a caller
// can tell an unmapped fake address (e.g. one handed out before dae
// restarted) from a real one.
func Lookup(addr netip.Addr) (domain string, pool *Pool, fake bool) {
	if !addr.IsValid() {
		return "", nil, false
	}
	for _, p := range pools() {
		if !p.Contains(addr) {
			continue
		}
		if d, ok := p.Lookup(addr); ok {
			return d, p, true
		}
		fake = true
	}
	return "", nil, fake
}

// Prefixes returns the ranges of every pool the process keeps, current and
// retained, so routing can steer all of them to the control plane.
func Prefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range pools() {
		out = append(out, p.cfg.Prefixes()...)
	}
	return out
}
