/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package routing

import (
	"net/netip"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// InjectFakeIPPunt prepends the kernel-space-only line
//
//	dip(<fake-ip ranges>) -> <control plane routing>
//
// to normalized routing rules. A connection to a fake address must be routed
// by the domain it stands for, which only the control plane knows; evaluated
// in kernel space, a dip rule such as dip(geoip:private) -> direct (which
// contains 198.18.0.0/15) would claim it and send it, unproxied, to an
// address that leads nowhere. The userspace matcher skips the line, so the
// punted connection is re-routed over the user's rules with the mapped
// domain. Rules are returned unchanged when there are no ranges.
func InjectFakeIPPunt(rules []*config_parser.RoutingRule, prefixes []netip.Prefix) []*config_parser.RoutingRule {
	if len(prefixes) == 0 {
		return rules
	}
	params := make([]*config_parser.Param, 0, len(prefixes))
	seen := make(map[netip.Prefix]struct{}, len(prefixes))
	for _, p := range prefixes {
		p = p.Masked()
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		params = append(params, &config_parser.Param{Val: p.String()})
	}
	punt := &config_parser.RoutingRule{
		AndFunctions: []*config_parser.Function{{Name: consts.Function_Ip, Params: params}},
		Outbound:     config_parser.Function{Name: consts.OutboundControlPlaneRouting.String()},
	}
	out := make([]*config_parser.RoutingRule, 0, len(rules)+1)
	out = append(out, punt)
	return append(out, rules...)
}
