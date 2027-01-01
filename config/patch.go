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
	patchRuleProviders,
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

// patchGroupDialerProxy validates group dialer_proxy references, both the
// group option and the [dialer_proxy: ...] filter annotations: the transit
// group must exist, must not be the group itself, and the chain formed by all
// references together must not contain a cycle.
func patchGroupDialerProxy(params *Config) error {
	return ValidateGroupDialerProxy(params.Group)
}

// DialerProxyEdge is one dialer_proxy reference of a group: the group option
// (Filter < 0) or the annotation of filter line Filter.
type DialerProxyEdge struct {
	Via    string
	Filter int
}

// FilterAnnotationDialerProxy returns the [dialer_proxy: ...] value of one
// filter line's annotation, and whether the line sets one. As for every filter
// annotation, only the first setting counts.
func FilterAnnotationDialerProxy(annotation []*config_parser.Param) (string, bool) {
	for _, param := range annotation {
		if param != nil && param.Key == "dialer_proxy" {
			return strings.TrimSpace(param.Val), true
		}
	}
	return "", false
}

// GroupDialerProxyEdges lists every dialer_proxy reference of a group: the
// group option first, then the filter annotations in line order.
func GroupDialerProxyEdges(g Group) []DialerProxyEdge {
	var edges []DialerProxyEdge
	if g.DialerProxy != "" {
		edges = append(edges, DialerProxyEdge{Via: strings.TrimSpace(g.DialerProxy), Filter: -1})
	}
	for i, annotation := range g.FilterAnnotation {
		if via, ok := FilterAnnotationDialerProxy(annotation); ok {
			edges = append(edges, DialerProxyEdge{Via: via, Filter: i})
		}
	}
	return edges
}

func (e DialerProxyEdge) describe(g Group) string {
	if e.Filter < 0 || e.Filter >= len(g.Filter) {
		if e.Filter < 0 {
			return "dialer_proxy"
		}
		return "filter annotation dialer_proxy"
	}
	return fmt.Sprintf("filter annotation dialer_proxy (on \"filter: %v\")", formatFilterLine(g.Filter[e.Filter]))
}

func formatFilterLine(functions []*config_parser.Function) string {
	parts := make([]string, 0, len(functions))
	for _, f := range functions {
		if f != nil {
			parts = append(parts, f.String(true, false, true))
		}
	}
	return strings.Join(parts, " && ")
}

// DialerProxyTransits returns the groups reached from seeds through
// dialer_proxy references (directly or transitively) that are not in seeds
// themselves, in config order. A group used only as a transit carries the
// traffic of the groups chained behind it, so it needs health checks too.
func DialerProxyTransits(groups []Group, seeds map[string]struct{}) []string {
	index := make(map[string]int, len(groups))
	for i, g := range groups {
		index[g.Name] = i
	}
	reached := make(map[string]struct{}, len(seeds))
	var queue []string
	for name := range seeds {
		reached[name] = struct{}{}
		queue = append(queue, name)
	}
	added := make(map[string]struct{})
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		i, ok := index[name]
		if !ok {
			continue
		}
		for _, e := range GroupDialerProxyEdges(groups[i]) {
			if e.Via == "" {
				continue
			}
			if _, seen := reached[e.Via]; seen {
				continue
			}
			reached[e.Via] = struct{}{}
			added[e.Via] = struct{}{}
			queue = append(queue, e.Via)
		}
	}
	var out []string
	for _, g := range groups {
		if _, ok := added[g.Name]; ok {
			out = append(out, g.Name)
		}
	}
	return out
}

// ValidateGroupDialerProxy checks the dialer_proxy references of groups.
func ValidateGroupDialerProxy(groups []Group) error {
	index := make(map[string]int, len(groups))
	for i, g := range groups {
		index[g.Name] = i
	}
	for _, g := range groups {
		for _, e := range GroupDialerProxyEdges(g) {
			what := e.describe(g)
			if e.Via == "" {
				return fmt.Errorf("group %q: %s must name a group", g.Name, what)
			}
			if e.Via == g.Name {
				return fmt.Errorf("group %q: %s cannot refer to the group itself", g.Name, what)
			}
			if _, ok := index[e.Via]; !ok {
				if e.Via == consts.OutboundDirect.String() || e.Via == consts.OutboundBlock.String() {
					hint := "remove dialer_proxy to dial directly"
					if e.Filter >= 0 {
						hint = "remove the annotation to dial directly"
						if g.DialerProxy != "" {
							hint = "put the line in a group without dialer_proxy to dial directly"
						}
					}
					return fmt.Errorf("group %q: %s %q is a built-in outbound, not a group; %s", g.Name, what, e.Via, hint)
				}
				return fmt.Errorf("group %q: %s refers to group %q, which does not exist", g.Name, what, e.Via)
			}
		}
	}
	// With filter annotations a group can reference several transit groups,
	// so the references form a general directed graph. A depth-first walk
	// from each group in config order reports the first cycle it meets.
	const (
		unvisited = iota
		onPath
		done
	)
	state := make([]int, len(groups))
	var path []string
	var walk func(i int) error
	walk = func(i int) error {
		state[i] = onPath
		path = append(path, groups[i].Name)
		seen := map[string]bool{}
		for _, e := range GroupDialerProxyEdges(groups[i]) {
			if seen[e.Via] {
				continue
			}
			seen[e.Via] = true
			j := index[e.Via]
			switch state[j] {
			case onPath:
				start := 0
				for k, name := range path {
					if name == groups[j].Name {
						start = k
						break
					}
				}
				cycle := append(append([]string{}, path[start:]...), groups[j].Name)
				return fmt.Errorf("group %q: dialer_proxy forms a cycle: %s", groups[j].Name, strings.Join(cycle, " -> "))
			case unvisited:
				if err := walk(j); err != nil {
					return err
				}
			}
		}
		path = path[:len(path)-1]
		state[i] = done
		return nil
	}
	for i := range groups {
		if state[i] == unvisited {
			if err := walk(i); err != nil {
				return err
			}
		}
	}
	return nil
}

// GroupDialerProxyOrder returns group indexes ordered so that every transit
// group (named by the group option or by a filter annotation) comes before
// the groups chained behind it. Groups keep their config order otherwise. The
// references must already be valid.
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
		for _, e := range GroupDialerProxyEdges(groups[i]) {
			if j, ok := index[e.Via]; ok {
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
