/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"fmt"
	"strings"

	"github.com/daeuniverse/dae/common"
	"github.com/sirupsen/logrus"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

type patch func(params *Config) error

var patches = []patch{
	patchBootstrapResolver,
	patchCheckInterval,
	patchTcpCheckHttpMethod,
	patchEmptyDns,
	patchMustOutbound,
	patchGroupDialerProxy,
}

func patchBootstrapResolver(params *Config) error {
	_, err := BootstrapResolvers(&params.Global)
	return err
}

func patchTcpCheckHttpMethod(params *Config) error {
	if !common.IsValidHttpMethod(params.Global.TcpCheckHttpMethod) {
		logrus.Warnf("Unknown HTTP Method '%v'. Fallback to 'CONNECT'.", params.Global.TcpCheckHttpMethod)
		params.Global.TcpCheckHttpMethod = "CONNECT"
	}
	return nil
}

// patchCheckInterval rejects intervals that can panic the connectivity check
// scheduler when passed to the random phase spread.
func patchCheckInterval(params *Config) error {
	if params.Global.CheckInterval <= 0 {
		return fmt.Errorf(
			"global check_interval must be a positive duration (got \"%v\")",
			params.Global.CheckInterval)
	}
	for _, group := range params.Group {
		// Zero means inherit the validated global interval.
		if group.CheckInterval < 0 {
			return fmt.Errorf(
				"group %q check_interval must not be negative (got \"%v\")",
				group.Name, group.CheckInterval)
		}
	}
	return nil
}

func patchEmptyDns(params *Config) error {
	if params.Dns.Routing.Request.Fallback == nil {
		params.Dns.Routing.Request.Fallback = consts.DnsRequestOutboundIndex_AsIs.String()
	}
	if params.Dns.Routing.Response.Fallback == nil {
		params.Dns.Routing.Response.Fallback = consts.DnsResponseOutboundIndex_Accept.String()
	}
	return nil
}

func patchMustOutbound(params *Config) error {
	for i := range params.Routing.Rules {
		if strings.HasPrefix(params.Routing.Rules[i].Outbound.Name, "must_") {
			if params.Routing.Rules[i].Outbound.Name == "must_rules" {
				// Reserve must_rules.
				continue
			}
			params.Routing.Rules[i].Outbound.Name = strings.TrimPrefix(params.Routing.Rules[i].Outbound.Name, "must_")
			params.Routing.Rules[i].Outbound.Params = append(params.Routing.Rules[i].Outbound.Params, &config_parser.Param{
				Val: "must",
			})
		}
	}
	f, err := ParseFunctionOrString(params.Routing.Fallback)
	if err != nil {
		return err
	}
	if after, ok := strings.CutPrefix(f.Name, "must_"); ok {
		f.Name = after
		f.Params = append(f.Params, &config_parser.Param{
			Val: "must",
		})
		params.Routing.Fallback = f
	}
	return nil
}

// patchGroupDialerProxy validates group dialer_proxy references: the transit
// group must exist, must not be the group itself, and the chain formed by the
// references must not contain a cycle.
func patchGroupDialerProxy(params *Config) error {
	return ValidateGroupDialerProxy(params.Group)
}

// ValidateGroupDialerProxy checks the dialer_proxy references of groups.
func ValidateGroupDialerProxy(groups []Group) error {
	index := make(map[string]int, len(groups))
	for i, g := range groups {
		index[g.Name] = i
	}
	for _, g := range groups {
		via := strings.TrimSpace(g.DialerProxy)
		if g.DialerProxy == "" {
			continue
		}
		if via == "" {
			return fmt.Errorf("group %q: dialer_proxy must name a group", g.Name)
		}
		if via == g.Name {
			return fmt.Errorf("group %q: dialer_proxy cannot refer to the group itself", g.Name)
		}
		if _, ok := index[via]; !ok {
			if via == consts.OutboundDirect.String() || via == consts.OutboundBlock.String() {
				return fmt.Errorf("group %q: dialer_proxy %q is a built-in outbound, not a group; remove dialer_proxy to dial directly", g.Name, via)
			}
			return fmt.Errorf("group %q: dialer_proxy refers to group %q, which does not exist", g.Name, via)
		}
	}
	// Each group has at most one transit, so the references form a functional
	// graph: walking from every group either ends or revisits a group.
	for _, g := range groups {
		path := []string{g.Name}
		seen := map[string]bool{g.Name: true}
		cur := g
		for cur.DialerProxy != "" {
			next := groups[index[strings.TrimSpace(cur.DialerProxy)]]
			path = append(path, next.Name)
			if seen[next.Name] {
				return fmt.Errorf("group %q: dialer_proxy forms a cycle: %s", g.Name, strings.Join(path, " -> "))
			}
			seen[next.Name] = true
			cur = next
		}
	}
	return nil
}

// GroupDialerProxyOrder returns group indexes ordered so that every transit
// group comes before the groups chained behind it. Groups keep their config
// order otherwise. The references must already be valid.
func GroupDialerProxyOrder(groups []Group) []int {
	index := make(map[string]int, len(groups))
	for i, g := range groups {
		index[g.Name] = i
	}
	order := make([]int, 0, len(groups))
	done := make([]bool, len(groups))
	var visit func(i int, depth int)
	visit = func(i int, depth int) {
		if done[i] || depth > len(groups) {
			return
		}
		if via := strings.TrimSpace(groups[i].DialerProxy); via != "" {
			if j, ok := index[via]; ok {
				visit(j, depth+1)
			}
		}
		if !done[i] {
			done[i] = true
			order = append(order, i)
		}
	}
	for i := range groups {
		visit(i, 0)
	}
	return order
}
