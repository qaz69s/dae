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

// GroupMembersResult is what BuildGroupMembers made of a group's members.
type GroupMembersResult struct {
	Dialers     []*dialer.Dialer
	Annotations []*dialer.Annotation
	// Owned lists the instances built for this group; the caller closes them
	// with the generation. Members shared with the dialer set are not listed.
	Owned []*dialer.Dialer
	// Chained counts the chained members per transit group, Direct the
	// members with a direct first hop, LeftOut the nodes dropped because they
	// cannot be chained (tsubasa).
	Chained map[string]int
	Direct  int
	LeftOut int
}

// BuildGroupMembers turns a group's filtered members (from
// FilterAndAnnotateWithDialerProxy) into the dialers the group selects from.
// A member whose annotation names a transit group gets its own chained
// instance built with chainOption(via); a member without one stays direct,
// cloned with groupOption when the group overrides check options and shared
// with the dialer set otherwise. Chained instances are always separate, so a
// node held directly and behind a transit (in this group or another), or
// behind two transits, keeps separate health, latency and statistics.
//
// A node that cannot be chained (ErrDialerProxyUnsupported) is left out with
// a warning; any other chaining failure is returned and never replaced by a
// direct instance.
func BuildGroupMembers(ctx context.Context, groupName string, dialers []*dialer.Dialer, annos []*dialer.Annotation,
	groupOption *dialer.GlobalOption, chainOption func(via string) (*dialer.GlobalOption, error), log logrusLogger) (*GroupMembersResult, error) {
	if len(dialers) != len(annos) {
		return nil, fmt.Errorf("[CODE BUG]: %d dialers and %d annotations", len(dialers), len(annos))
	}
	res := &GroupMembersResult{
		Dialers:     make([]*dialer.Dialer, 0, len(dialers)),
		Annotations: make([]*dialer.Annotation, 0, len(annos)),
		Chained:     make(map[string]int),
	}
	fail := func(err error) (*GroupMembersResult, error) {
		for _, d := range res.Owned {
			_ = d.Close()
		}
		return nil, err
	}
	for i, d := range dialers {
		anno := annos[i]
		if anno == nil {
			anno = &dialer.Annotation{}
		}
		if via := anno.DialerProxy; via != "" {
			option, err := chainOption(via)
			if err != nil {
				return fail(err)
			}
			chained, err := dialer.NewChainedDialer(ctx, option, d)
			if err != nil {
				if errors.Is(err, dialer.ErrDialerProxyUnsupported) {
					if log != nil {
						log.Warnf(`Group "%v": node "%v" is left out of dialer_proxy "%v": %v`, groupName, d.Property().Name, via, err)
					}
					res.LeftOut++
					continue
				}
				return fail(fmt.Errorf(`group "%v": chain node "%v" behind group "%v": %w`, groupName, d.Property().Name, via, err))
			}
			res.Owned = append(res.Owned, chained)
			res.Dialers = append(res.Dialers, chained)
			res.Annotations = append(res.Annotations, anno)
			res.Chained[via]++
			continue
		}
		res.Direct++
		if groupOption != nil {
			clone := d.CloneWithGlobalOptionContext(ctx, groupOption)
			res.Owned = append(res.Owned, clone)
			d = clone
		}
		res.Dialers = append(res.Dialers, d)
		res.Annotations = append(res.Annotations, anno)
	}
	return res, nil
}

// logrusLogger is the part of a logger BuildGroupMembers uses.
type logrusLogger interface {
	Warnf(format string, args ...any)
}
