/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// A mixed group holds hk-01 directly and behind transit "a" (filter
// annotation), plus jp-01 behind "a" only. Each instance must be its own
// member with its own ID, and the chained members say which transit they use.
func TestMixedDialerProxyGroupMembers(t *testing.T) {
	properties := testNodeProperties()
	direct := &dialer.GlobalOption{Log: logrus.New(), CheckInterval: 15 * time.Second}
	viaA := &dialer.GlobalOption{Log: logrus.New(), CheckInterval: 15 * time.Second, DialerProxyGroup: "a"}
	dialers := []*dialer.Dialer{
		newNamedDialer(direct, properties[0]),
		newNamedDialer(viaA, properties[0]),
		newNamedDialer(viaA, properties[1]),
	}
	annotations := []*dialer.Annotation{{}, {DialerProxy: "a"}, {DialerProxy: "a"}}
	policy := outbound.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Select}
	group := outbound.NewDialerGroup(direct, "mixed", dialers, annotations, policy, func(bool, *dialer.NetworkType, bool) {})
	t.Cleanup(func() { _ = group.Close() })

	ids := memberIDsOf(group.Dialers)
	require.Equal(t, nodeIDOf(properties[0]), ids[0], "the first instance keeps the node ID")
	require.NotEqual(t, ids[0], ids[1], "the chained instance of the same node is another member")
	require.Equal(t, chainedMemberIDOf(nodeIDOf(properties[0]), "a"), ids[1])
	require.Equal(t, nodeIDOf(properties[1]), ids[2], "a node held once keeps its node ID even when chained")

	members, indexByID := groupMembers(group)
	require.Len(t, members, 3)
	require.Nil(t, members[0].XDae)
	require.NotNil(t, members[1].XDae)
	require.Equal(t, "a", members[1].XDae.DialerProxy)
	require.Equal(t, nodeIDOf(properties[0]), members[1].XDae.NodeID)
	require.Equal(t, 1, indexByID[ids[1]])
	require.Equal(t, ids[1], *memberIDAt(group, 1))

	encoded, err := json.Marshal(members[0])
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "x-dae", "a direct member keeps its historical shape")

	// The same link from two subscriptions with the same transit is still one member.
	dup := memberIDsOf([]*dialer.Dialer{newNamedDialer(viaA, properties[0]), newNamedDialer(viaA, properties[0])})
	require.Equal(t, dup[0], dup[1])
}

func TestGroupConfigListsFilterDialerProxies(t *testing.T) {
	item := newMappedGroup(t, "mixed", outbound.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency}, testNodeProperties()...)
	item.conf.FilterAnnotation = [][]*config_parser.Param{
		{{Key: "dialer_proxy", Val: "a"}},
		nil,
		{{Key: "add_latency", Val: "5ms"}, {Key: "dialer_proxy", Val: "b"}},
		{{Key: "dialer_proxy", Val: "a"}},
	}
	require.Equal(t, []string{"a", "b"}, groupConfigOf(item).XDae.FilterDialerProxy)
	item.conf.FilterAnnotation = nil
	encoded, err := json.Marshal(groupConfigOf(item).XDae)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "filter_dialer_proxy")
}
