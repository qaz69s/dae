/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

// ErrDialerProxyNoTransit reports that a chained dial found no node to go
// through in its transit group. It is returned instead of dialing directly.
var ErrDialerProxyNoTransit = errors.New("dialer_proxy: transit group has no usable node")

// ErrDialerProxyTransitNoUDP reports a UDP dial whose selected transit node
// cannot carry UDP. The dial fails rather than leaving the chain.
var ErrDialerProxyTransitNoUDP = errors.New("dialer_proxy: transit node does not carry UDP")

// TransitDialer is the first hop of every node in a group with dialer_proxy.
// Each dial picks the transit group's current node with the transit group's
// own policy, health and runtime selection, so a switch in the transit group
// is followed by the next connection (including the landing nodes' health
// checks). It never dials directly.
type TransitDialer struct {
	group *DialerGroup
}

// NewTransitDialer returns the first-hop dialer for groups chained behind
// group.
func NewTransitDialer(group *DialerGroup) *TransitDialer {
	return &TransitDialer{group: group}
}

// Group returns the transit group.
func (t *TransitDialer) Group() *DialerGroup {
	if t == nil {
		return nil
	}
	return t.group
}

// Select returns the transit node the next dial of network to addr would use.
func (t *TransitDialer) Select(network, addr string) (*dialer.Dialer, error) {
	if t == nil || t.group == nil {
		return nil, ErrDialerProxyNoTransit
	}
	magic, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	l4 := consts.L4ProtoStr_TCP
	switch magic.Network {
	case "tcp", "tcp4", "tcp6":
	case "udp", "udp4", "udp6":
		l4 = consts.L4ProtoStr_UDP
	default:
		return nil, fmt.Errorf("dialer_proxy: unsupported network %q", magic.Network)
	}
	ipVersion := consts.IpVersionStr_4
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			ipVersion = consts.IpVersionFromAddr(ip.Unmap())
		} else if magic.IPVersion == string(consts.IpVersionStr_6) {
			ipVersion = consts.IpVersionStr_6
		}
	}
	networkType := &dialer.NetworkType{
		L4Proto:         l4,
		IpVersion:       ipVersion,
		IsDns:           false,
		UdpHealthDomain: dialer.UdpHealthDomainData,
	}
	// Not strict: the address the transit node is asked to reach is resolved
	// by the transit node, so either of its IP families may carry it.
	d, _, _, err := t.group.SelectWithExclusionResult(networkType, false, nil)
	if err != nil || d == nil {
		// Probe the transit group sooner, as the data path does on a miss.
		t.group.Resuscitate(networkType)
		if err == nil {
			err = ErrNoAliveDialer
		}
		return nil, fmt.Errorf("%w: group %q (%v): %v", ErrDialerProxyNoTransit, t.group.Name, networkType.StringWithoutDns(), err)
	}
	return d, nil
}

// DialContext dials addr through the transit group's current node.
func (t *TransitDialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	d, err := t.Select(network, addr)
	if err != nil {
		return nil, err
	}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		name := d.Property().Name
		if isUDPNetwork(network) && errors.Is(err, netproxy.UnsupportedTunnelTypeError) {
			return nil, fmt.Errorf("%w: group %q node %q (%s)", ErrDialerProxyTransitNoUDP, t.group.Name, name, d.Property().Protocol)
		}
		return nil, fmt.Errorf("dialer_proxy: via group %q node %q: %w", t.group.Name, name, err)
	}
	return conn, nil
}

func isUDPNetwork(network string) bool {
	magic, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return false
	}
	switch magic.Network {
	case "udp", "udp4", "udp6":
		return true
	}
	return false
}
