/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"fmt"
	"net/url"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/fakeip"
	"github.com/daeuniverse/dae/config"
)

// parseFakeIPUpstreams parses every fakeip:// upstream in the config. Two
// upstreams may share a range only when their ranges are identical (they then
// share one pool); upstreams whose ranges overlap otherwise would evict each
// other's pool from the registry and lose their mappings, so they are refused.
func parseFakeIPUpstreams(dnsCfg *config.Dns) ([]fakeip.Config, error) {
	if dnsCfg == nil {
		return nil, nil
	}
	var cfgs []fakeip.Config
	var raws []string
	for _, upstreamRaw := range dnsCfg.Upstream {
		_, link := common.GetTagFromLinkLikePlaintext(string(upstreamRaw))
		u, err := url.Parse(link)
		if err != nil || UpstreamScheme(u.Scheme) != UpstreamScheme_Fakeip {
			continue
		}
		cfg, err := fakeip.ParseURL(u)
		if err != nil {
			return nil, fmt.Errorf("%w: %v: %w", ErrBadUpstreamFormat, upstreamRaw, err)
		}
		for i, prev := range cfgs {
			if prev.Key() != cfg.Key() && fakeIPRangesOverlap(prev, cfg) {
				return nil, fmt.Errorf("%w: %v: fakeip range %v overlaps %v of %v; give both upstreams the same ranges or ranges that do not overlap",
					ErrBadUpstreamFormat, upstreamRaw, cfg.Key(), prev.Key(), raws[i])
			}
		}
		cfgs = append(cfgs, cfg)
		raws = append(raws, string(upstreamRaw))
	}
	return cfgs, nil
}

func fakeIPRangesOverlap(a, b fakeip.Config) bool {
	for _, pa := range a.Prefixes() {
		for _, pb := range b.Prefixes() {
			if pa.Overlaps(pb) {
				return true
			}
		}
	}
	return false
}

// ValidateFakeIPUpstreams checks the options of every fakeip:// upstream
// without registering a pool, for `dae validate`.
func ValidateFakeIPUpstreams(dnsCfg *config.Dns) error {
	_, err := parseFakeIPUpstreams(dnsCfg)
	return err
}

// AcquireFakeIPPools registers the pool of every fakeip:// upstream in the
// config and returns them, and forgets pools of earlier configs that never
// mapped a domain. Upstreams are otherwise initialized lazily, but
// routing has to know the fake ranges before the first DNS query so it can
// steer connections to them through the control plane.
func AcquireFakeIPPools(dnsCfg *config.Dns) ([]*fakeip.Pool, error) {
	cfgs, err := parseFakeIPUpstreams(dnsCfg)
	if err != nil {
		return nil, err
	}
	if dnsCfg == nil {
		return nil, nil
	}
	var pools []*fakeip.Pool
	for _, cfg := range cfgs {
		pools = append(pools, fakeip.Acquire(cfg))
	}
	fakeip.DropUnused(pools)
	return pools, nil
}
