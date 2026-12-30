/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"testing"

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
