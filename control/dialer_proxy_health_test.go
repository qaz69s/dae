/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/sirupsen/logrus"
)

// A node chained behind a transit group measures the whole chain, so reload
// must not hand its health to (or take it from) the same node dialed directly
// or through another transit group.
func TestDialerHealthCheckConfigEqualSeparatesDialerProxyChains(t *testing.T) {
	newDialer := func(via string) *dialer.Dialer {
		option := &dialer.GlobalOption{Log: logrus.New(), DialerProxyGroup: via}
		_d, p := dialer.NewDirectDialer(option, true)
		d := dialer.NewDialerContext(context.Background(), _d, option, dialer.InstanceOption{DisableCheck: true}, p)
		t.Cleanup(func() { _ = d.Close() })
		return d
	}
	direct, viaA, viaA2, viaB := newDialer(""), newDialer("a"), newDialer("a"), newDialer("b")
	if !dialerHealthCheckConfigEqual(viaA, viaA2) {
		t.Fatal("two generations of the same chain must share health")
	}
	if dialerHealthCheckConfigEqual(direct, viaA) || dialerHealthCheckConfigEqual(viaA, direct) {
		t.Fatal("a chained node must not inherit its direct health")
	}
	if dialerHealthCheckConfigEqual(viaA, viaB) {
		t.Fatal("chains through different transit groups must not share health")
	}
}

// In a mixed group (filter annotation [dialer_proxy: ...]) one node can be a
// member twice, directly and chained. Reload must pair each instance with the
// previous generation's instance of the same transit, not just the same name.
func TestInheritDialerHealthPairsMixedGroupInstancesByTransit(t *testing.T) {
	newDialer := func(via string) *dialer.Dialer {
		option := &dialer.GlobalOption{Log: logrus.New(), DialerProxyGroup: via, CheckInterval: time.Minute}
		_d, p := dialer.NewDirectDialer(option, true)
		p.Name = "hk-01"
		d := dialer.NewDialerContext(context.Background(), _d, option, dialer.InstanceOption{DisableCheck: true}, p)
		t.Cleanup(func() { _ = d.Close() })
		return d
	}
	newPlane := func(members ...*dialer.Dialer) *ControlPlane {
		annos := make([]*dialer.Annotation, len(members))
		for i, d := range members {
			annos[i] = &dialer.Annotation{DialerProxy: d.DialerProxyGroup}
		}
		g := outbound.NewDialerGroup(&dialer.GlobalOption{Log: logrus.New()}, "mixed", members, annos,
			outbound.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency}, func(bool, *dialer.NetworkType, bool) {})
		t.Cleanup(func() { _ = g.Close() })
		return &ControlPlane{outbounds: []*outbound.DialerGroup{g}}
	}
	nt := &dialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}

	// Previous generation: the chained instance is down, the direct one is up.
	oldViaA, oldDirect := newDialer("a"), newDialer("")
	oldViaA.ReportUnavailableForced(nt, errors.New("chain down"))
	previous := newPlane(oldViaA, oldDirect)

	// New generation lists them in the other order.
	newDirect, newViaA := newDialer(""), newDialer("a")
	current := newPlane(newDirect, newViaA)
	current.InheritDialerHealthFrom(previous)

	if !newDirect.MustGetAlive(nt) {
		t.Fatal("the direct instance inherited the chained instance's failure")
	}
	if newViaA.MustGetAlive(nt) {
		t.Fatal("the chained instance did not inherit its own previous health")
	}
}
