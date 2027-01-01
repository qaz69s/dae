/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/stretchr/testify/require"
)

// recordingDialer stands in for a transit node's protocol dialer.
type recordingDialer struct {
	mu     sync.Mutex
	calls  []string
	noUDP  bool
	failed error
}

func (r *recordingDialer) DialContext(_ context.Context, network, addr string) (netproxy.Conn, error) {
	r.mu.Lock()
	r.calls = append(r.calls, network+" "+addr)
	r.mu.Unlock()
	if r.failed != nil {
		return nil, r.failed
	}
	if r.noUDP && isUDPNetwork(network) {
		return nil, netproxy.UnsupportedTunnelTypeError
	}
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

func (r *recordingDialer) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func newTransitTestOption() *dialer.GlobalOption {
	return &dialer.GlobalOption{
		Log:               log,
		TcpCheckOptionRaw: dialer.TcpCheckOptionRaw{Raw: []string{testTcpCheckUrl}},
		CheckDnsOptionRaw: dialer.CheckDnsOptionRaw{Raw: []string{testUdpCheckDns}},
		CheckInterval:     15 * time.Second,
	}
}

func newTransitGroup(t *testing.T, policy DialerSelectionPolicy, members ...*recordingDialer) (*DialerGroup, []*dialer.Dialer) {
	t.Helper()
	option := newTransitTestOption()
	dialers := make([]*dialer.Dialer, 0, len(members))
	for i, m := range members {
		dialers = append(dialers, dialer.NewDialerContext(context.Background(), m, option,
			dialer.InstanceOption{DisableCheck: true},
			&dialer.Property{Property: D.Property{Name: string(rune('A' + i)), Protocol: "test"}}))
	}
	group := NewDialerGroup(option, "transit", dialers, newEmptyAnnotations(len(dialers)), policy,
		func(bool, *dialer.NetworkType, bool) {})
	t.Cleanup(func() { _ = group.Close() })
	return group, dialers
}

func TestTransitDialerFollowsTransitSelectorSwitch(t *testing.T) {
	a, b := &recordingDialer{}, &recordingDialer{}
	group, _ := newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Select}, a, b)
	transit := NewTransitDialer(group)

	conn, err := transit.DialContext(context.Background(), "tcp", "landing.example:443")
	require.NoError(t, err)
	_ = conn.Close()
	require.Equal(t, 1, a.count())
	require.Equal(t, 0, b.count())

	_, err = group.SetSelection(SelectionNetworkTCP, 1)
	require.NoError(t, err)
	conn, err = transit.DialContext(context.Background(), "tcp", "landing.example:443")
	require.NoError(t, err)
	_ = conn.Close()
	require.Equal(t, 1, a.count(), "a switch of the transit group must be followed by the next dial")
	require.Equal(t, 1, b.count())
	require.Equal(t, "tcp landing.example:443", b.calls[0], "the landing server address must be handed to the transit node unchanged")
}

func TestTransitDialerFollowsTransitHealth(t *testing.T) {
	a, b := &recordingDialer{}, &recordingDialer{}
	group, dialers := newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency}, a, b)
	transit := NewTransitDialer(group)

	first, err := transit.Select("tcp", "203.0.113.7:443")
	require.NoError(t, err)
	other := dialers[0]
	if first == dialers[0] {
		other = dialers[1]
	}
	// The selected transit node goes down: the next dial moves to the other.
	for _, nt := range []*dialer.NetworkType{
		{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4},
		{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_6},
	} {
		first.ReportUnavailableForced(nt, errors.New("offline"))
	}
	next, err := transit.Select("tcp", "203.0.113.7:443")
	require.NoError(t, err)
	require.Same(t, other, next)
}

func TestTransitDialerNeverFallsBackToDirect(t *testing.T) {
	t.Run("all transit nodes dead", func(t *testing.T) {
		a, b := &recordingDialer{}, &recordingDialer{}
		group, dialers := newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency}, a, b)
		for _, d := range dialers {
			for _, nt := range []*dialer.NetworkType{
				{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4},
				{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_6},
			} {
				d.ReportUnavailableForced(nt, errors.New("offline"))
			}
		}
		_, err := NewTransitDialer(group).DialContext(context.Background(), "tcp", "203.0.113.7:443")
		require.ErrorIs(t, err, ErrDialerProxyNoTransit)
		require.Equal(t, 0, a.count()+b.count())
	})
	t.Run("empty transit group", func(t *testing.T) {
		group, _ := newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency})
		_, err := NewTransitDialer(group).DialContext(context.Background(), "tcp", "203.0.113.7:443")
		require.ErrorIs(t, err, ErrDialerProxyNoTransit)
	})
	t.Run("landing node behind a dead transit does not dial its server", func(t *testing.T) {
		// A real listener stands in for the landing server: a direct
		// fallback would connect to it.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = ln.Close() }()
		accepted := make(chan struct{}, 1)
		go func() {
			if c, err := ln.Accept(); err == nil {
				accepted <- struct{}{}
				_ = c.Close()
			}
		}()

		group, _ := newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency})
		option := newTransitTestOption()
		option.UpstreamDialer = NewTransitDialer(group)
		option.DialerProxyGroup = group.Name
		src := newLinkDialer(t, "socks5://"+ln.Addr().String())
		landing, err := dialer.NewChainedDialer(context.Background(), option, src)
		require.NoError(t, err)
		defer func() { _ = landing.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = landing.DialContext(ctx, "tcp", "198.51.100.1:80")
		require.ErrorIs(t, err, ErrDialerProxyNoTransit)
		select {
		case <-accepted:
			t.Fatal("landing node dialed its server directly")
		case <-time.After(200 * time.Millisecond):
		}
	})
}

func TestTransitDialerRejectsUDPThroughTransitWithoutUDP(t *testing.T) {
	a := &recordingDialer{noUDP: true}
	group, _ := newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, a)
	_, err := NewTransitDialer(group).DialContext(context.Background(), "udp", "203.0.113.7:443")
	require.ErrorIs(t, err, ErrDialerProxyTransitNoUDP)
	require.Contains(t, err.Error(), `node "A"`)

	b := &recordingDialer{}
	group, _ = newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, b)
	conn, err := NewTransitDialer(group).DialContext(context.Background(), "udp", "203.0.113.7:443")
	require.NoError(t, err)
	_ = conn.Close()
	require.Equal(t, []string{"udp 203.0.113.7:443"}, b.calls)
}

func TestTransitDialerKeepsSoMarkInNetwork(t *testing.T) {
	a := &recordingDialer{}
	group, _ := newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, a)
	network := netproxy.MagicNetwork{Network: "tcp", Mark: 0x80}.Encode()
	conn, err := NewTransitDialer(group).DialContext(context.Background(), network, "203.0.113.7:443")
	require.NoError(t, err)
	_ = conn.Close()
	require.Equal(t, network+" 203.0.113.7:443", a.calls[0], "the transit node must receive dae's socket mark unchanged")
}

func TestChainedDialerRefusesNodesThatIgnoreUpstream(t *testing.T) {
	require.ErrorIs(t, dialer.CheckChainable("tsubasa://psk@example.com:443"), dialer.ErrDialerProxyUnsupported)
	require.ErrorIs(t, dialer.CheckChainable("node: socks5://a:1 -> tsubasa://psk@example.com:443"), dialer.ErrDialerProxyUnsupported)
	require.NoError(t, dialer.CheckChainable("socks5://a:1"))
	require.NoError(t, dialer.CheckChainable("tidal://pw@example.com:443"))
	require.NoError(t, dialer.CheckChainable("ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388 -> socks5://a:1"))
}

func newLinkDialer(t *testing.T, link string) *dialer.Dialer {
	t.Helper()
	d, err := dialer.NewFromLinkContext(context.Background(), newTransitTestOption(), dialer.InstanceOption{DisableCheck: true}, link, "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.Close() })
	return d
}
