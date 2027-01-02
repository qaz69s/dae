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

// ValidateFakeIPUpstreams checks the options of every fakeip:// upstream
// without registering a pool, for `dae validate`.
func ValidateFakeIPUpstreams(dnsCfg *config.Dns) error {
	if dnsCfg == nil {
		return nil
	}
	for _, upstreamRaw := range dnsCfg.Upstream {
		_, link := common.GetTagFromLinkLikePlaintext(string(upstreamRaw))
		u, err := url.Parse(link)
		if err != nil || UpstreamScheme(u.Scheme) != UpstreamScheme_Fakeip {
			continue
		}
		if _, err := fakeip.ParseURL(u); err != nil {
			return fmt.Errorf("%w: %v: %w", ErrBadUpstreamFormat, upstreamRaw, err)
		}
	}
	return nil
}

// AcquireFakeIPPools registers the pool of every fakeip:// upstream in the
// config and returns them, and forgets pools of earlier configs that never
// mapped a domain. Upstreams are otherwise initialized lazily, but
// routing has to know the fake ranges before the first DNS query so it can
// steer connections to them through the control plane.
func AcquireFakeIPPools(dnsCfg *config.Dns) ([]*fakeip.Pool, error) {
	if dnsCfg == nil {
		return nil, nil
	}
	var pools []*fakeip.Pool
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
		pools = append(pools, fakeip.Acquire(cfg))
	}
	fakeip.DropUnused(pools)
	return pools, nil
}
