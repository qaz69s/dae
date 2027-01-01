/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

// SelfDial opens a TCP connection for one of dae's own outgoing requests
// (dashboard and core upgrades) through an outbound group, so the request
// takes the same path a LAN client's request to that host would.
//
// groupName picks the outbound group by name; when it is empty the group is
// chosen by dae's routing rules for the host, as if a client had connected
// to it. The direct and block outbounds dial nothing here: ok is false and
// the caller dials directly itself.
func (c *ControlPlane) SelfDial(ctx context.Context, groupName, addr string) (conn netproxy.Conn, outboundName string, ok bool, err error) {
	if c == nil || len(c.outbounds) <= int(consts.OutboundUserDefinedMin) {
		return nil, "", false, nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", false, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, "", false, fmt.Errorf("bad port %q: %w", portStr, err)
	}

	mark := c.soMarkFromDae
	var index consts.OutboundIndex
	if groupName != "" {
		found := false
		for i, group := range c.outbounds {
			if group != nil && group.Name == groupName {
				index, found = consts.OutboundIndex(i), true
				break
			}
		}
		if !found {
			return nil, "", false, fmt.Errorf("outbound group %q is not defined", groupName)
		}
	} else {
		// The userspace matcher needs an address; a domain rule decides on
		// the host name, and an address that fails to resolve still lets the
		// domain and fallback rules apply.
		dst := netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port))
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			dst = netip.AddrPortFrom(ip, uint16(port))
		} else if ips, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip4", host); lookupErr == nil && len(ips) > 0 {
			dst = netip.AddrPortFrom(ips[0], uint16(port))
		}
		domain := host
		if _, parseErr := netip.ParseAddr(host); parseErr == nil {
			domain = ""
		}
		src := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		var routeMark uint32
		index, routeMark, _, err = c.Route(src, dst, domain, consts.L4ProtoType_TCP, nil)
		if err != nil {
			return nil, "", false, fmt.Errorf("route %v: %w", host, err)
		}
		if routeMark != 0 {
			mark = routeMark
		}
	}

	if index == consts.OutboundDirect || index == consts.OutboundBlock || int(index) >= len(c.outbounds) {
		return nil, index.String(), false, nil
	}
	group := c.outbounds[index]
	networkType := &dialer.NetworkType{
		L4Proto:         consts.L4ProtoStr_TCP,
		IpVersion:       consts.IpVersionStr_4,
		UdpHealthDomain: dialer.UdpHealthDomainData,
	}
	d, _, err := group.Select(networkType, false)
	if err != nil {
		return nil, group.Name, false, fmt.Errorf("select dialer from group %v: %w", group.Name, err)
	}
	// Hand the proxy the host name so it resolves it remotely, away from a
	// local resolver that may answer with an unreachable address.
	conn, err = d.DialContext(ctx, common.MagicNetwork("tcp", mark, c.mptcp), addr)
	if err != nil {
		return nil, group.Name, true, fmt.Errorf("dial %v via %v: %w", addr, group.Name, err)
	}
	return conn, group.Name, true, nil
}
