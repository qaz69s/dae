/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/stretchr/testify/require"
)

func subtagFilter(tag string) []*config_parser.Function {
	return []*config_parser.Function{{Name: FilterInput_SubscriptionTag, Params: []*config_parser.Param{{Val: tag}}}}
}

func nameKeywordFilter(keyword string) []*config_parser.Function {
	return []*config_parser.Function{{Name: FilterInput_Name, Params: []*config_parser.Param{{Key: FilterKey_Name_Keyword, Val: keyword}}}}
}

func viaAnno(via string, extra ...*config_parser.Param) []*config_parser.Param {
	return append([]*config_parser.Param{{Key: "dialer_proxy", Val: via}}, extra...)
}

func newMixedTestSet(t *testing.T) *DialerSet {
	t.Helper()
	set := NewDialerSetFromLinksContext(context.Background(), newTransitTestOption(), map[string][]string{
		"sub_b": {"socks5://127.0.0.1:1081#b1", "socks5://127.0.0.1:1082#b2"},
		"sub_c": {"socks5://127.0.0.1:1083#c1"},
	}, nil)
	t.Cleanup(func() { _ = set.Close() })
	require.Len(t, set.dialers, 3)
	return set
}

type memberView struct{ name, via string }

func viewOf(dialers []*dialer.Dialer, annos []*dialer.Annotation) []memberView {
	out := make([]memberView, len(dialers))
	for i, d := range dialers {
		out[i] = memberView{d.Property().Name, annos[i].DialerProxy}
	}
	return out
}

func TestFilterAnnotationDialerProxyMixedSelection(t *testing.T) {
	set := newMixedTestSet(t)

	t.Run("annotated line chains, plain line stays direct", func(t *testing.T) {
		d, a, err := set.FilterAndAnnotateWithDialerProxy(
			[][]*config_parser.Function{subtagFilter("sub_b"), subtagFilter("sub_c")},
			[][]*config_parser.Param{viaAnno("a", &config_parser.Param{Key: "add_latency", Val: "7ms"}), nil}, "")
		require.NoError(t, err)
		require.Equal(t, []memberView{{"b1", "a"}, {"b2", "a"}, {"c1", ""}}, viewOf(d, a))
		require.Equal(t, 7*time.Millisecond, a[0].AddLatency, "dialer_proxy and add_latency share one annotation")
		require.Zero(t, a[2].AddLatency)
	})

	t.Run("group-level dialer_proxy fills lines without annotation, annotation wins", func(t *testing.T) {
		d, a, err := set.FilterAndAnnotateWithDialerProxy(
			[][]*config_parser.Function{subtagFilter("sub_b"), subtagFilter("sub_c")},
			[][]*config_parser.Param{viaAnno("a"), nil}, "t")
		require.NoError(t, err)
		require.Equal(t, []memberView{{"b1", "a"}, {"b2", "a"}, {"c1", "t"}}, viewOf(d, a))
	})

	t.Run("no filter uses group-level dialer_proxy", func(t *testing.T) {
		d, a, err := set.FilterAndAnnotateWithDialerProxy(nil, nil, "t")
		require.NoError(t, err)
		require.Equal(t, []memberView{{"b1", "t"}, {"b2", "t"}, {"c1", "t"}}, viewOf(d, a))
	})

	t.Run("node selected by direct and annotated lines is two members", func(t *testing.T) {
		d, a, err := set.FilterAndAnnotateWithDialerProxy(
			[][]*config_parser.Function{nameKeywordFilter("b1"), subtagFilter("sub_b")},
			[][]*config_parser.Param{nil, viaAnno("a")}, "")
		require.NoError(t, err)
		require.Equal(t, []memberView{{"b1", ""}, {"b1", "a"}, {"b2", "a"}}, viewOf(d, a))
		require.Same(t, d[0], d[1], "the filter returns the set's node; BuildGroupMembers makes the chained instance")
	})

	t.Run("same transit on two lines keeps first hit", func(t *testing.T) {
		d, a, err := set.FilterAndAnnotateWithDialerProxy(
			[][]*config_parser.Function{nameKeywordFilter("b1"), subtagFilter("sub_b")},
			[][]*config_parser.Param{viaAnno("a", &config_parser.Param{Key: "add_latency", Val: "1ms"}), viaAnno("a", &config_parser.Param{Key: "add_latency", Val: "2ms"})}, "")
		require.NoError(t, err)
		require.Equal(t, []memberView{{"b1", "a"}, {"b2", "a"}}, viewOf(d, a))
		require.Equal(t, time.Millisecond, a[0].AddLatency)
		require.Equal(t, 2*time.Millisecond, a[1].AddLatency)
	})

	t.Run("without dialer_proxy a node is a member once", func(t *testing.T) {
		d, a, err := set.FilterAndAnnotate(
			[][]*config_parser.Function{nameKeywordFilter("b1"), subtagFilter("sub_b")},
			[][]*config_parser.Param{nil, {{Key: "add_latency", Val: "3ms"}}})
		require.NoError(t, err)
		require.Equal(t, []memberView{{"b1", ""}, {"b2", ""}}, viewOf(d, a))
		require.Zero(t, a[0].AddLatency)
	})

	t.Run("two transits for one node are two members", func(t *testing.T) {
		d, a, err := set.FilterAndAnnotateWithDialerProxy(
			[][]*config_parser.Function{subtagFilter("sub_c"), nameKeywordFilter("c1")},
			[][]*config_parser.Param{viaAnno("a"), viaAnno("t")}, "")
		require.NoError(t, err)
		require.Equal(t, []memberView{{"c1", "a"}, {"c1", "t"}}, viewOf(d, a))
	})
}

func TestBuildGroupMembersSeparatesInstances(t *testing.T) {
	set := newMixedTestSet(t)
	transitA, _ := newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, &recordingDialer{})
	transitT, _ := newTransitGroup(t, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, &recordingDialer{})
	transits := map[string]*DialerGroup{"a": transitA, "t": transitT}
	options := map[string]*dialer.GlobalOption{}
	chainOption := func(via string) (*dialer.GlobalOption, error) {
		if o, ok := options[via]; ok {
			return o, nil
		}
		g, ok := transits[via]
		if !ok {
			return nil, errors.New("no such transit " + via)
		}
		o := newTransitTestOption()
		o.UpstreamDialer = NewTransitDialer(g)
		o.DialerProxyGroup = via
		options[via] = o
		return o, nil
	}
	d, a, err := set.FilterAndAnnotateWithDialerProxy(
		[][]*config_parser.Function{nameKeywordFilter("b1"), subtagFilter("sub_b"), nameKeywordFilter("b1")},
		[][]*config_parser.Param{nil, viaAnno("a"), viaAnno("t")}, "")
	require.NoError(t, err)
	res, err := BuildGroupMembers(context.Background(), "mixed", d, a, nil, chainOption, log)
	require.NoError(t, err)
	t.Cleanup(func() {
		for _, o := range res.Owned {
			_ = o.Close()
		}
	})
	require.Equal(t, []memberView{{"b1", ""}, {"b1", "a"}, {"b1", "t"}, {"b2", "a"}}, viewOf(res.Dialers, res.Annotations))
	require.Equal(t, 1, res.Direct)
	require.Equal(t, map[string]int{"a": 2, "t": 1}, res.Chained)
	require.Len(t, res.Owned, 3)

	direct, viaA, viaT := res.Dialers[0], res.Dialers[1], res.Dialers[2]
	require.Same(t, set.dialers[0], direct, "a direct member without group options shares the set's instance")
	require.NotSame(t, direct, viaA)
	require.NotSame(t, viaA, viaT)
	require.Equal(t, "", direct.DialerProxyGroup)
	require.Equal(t, "a", viaA.DialerProxyGroup)
	require.Equal(t, "t", viaT.DialerProxyGroup)

	// Health of one instance does not leak into the others.
	nt := &dialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}
	viaA.ReportUnavailableForced(nt, errors.New("chain a down"))
	require.False(t, viaA.MustGetAlive(nt))
	require.True(t, direct.MustGetAlive(nt))
	require.True(t, viaT.MustGetAlive(nt))

	// A missing transit is an error, never a direct member.
	_, err = BuildGroupMembers(context.Background(), "mixed", d[:2], []*dialer.Annotation{{}, {DialerProxy: "nope"}}, nil, chainOption, log)
	require.ErrorContains(t, err, "no such transit nope")

	// tsubasa cannot be chained and is left out; its direct line keeps it.
	tsu := newLinkDialer(t, "tsubasa://psk@example.com:443")
	res2, err := BuildGroupMembers(context.Background(), "mixed", []*dialer.Dialer{tsu, tsu},
		[]*dialer.Annotation{{}, {DialerProxy: "a"}}, nil, chainOption, log)
	require.NoError(t, err)
	require.Equal(t, 1, res2.LeftOut)
	require.Len(t, res2.Dialers, 1)
	require.Same(t, tsu, res2.Dialers[0])
}

// TestDialerProxyMixedGroupEndToEnd builds one group from two subscriptions:
// sub_b's landing node behind transit group "a" ([dialer_proxy: a]) and
// sub_c's node direct, over real local socks5 servers.
func TestDialerProxyMixedGroupEndToEnd(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "hello from target")
	}))
	defer target.Close()
	targetAddr := target.Listener.Addr().String()

	landing := startMiniSocks5(t, nil)
	_, landingPort, _ := net.SplitHostPort(landing.addr())
	transit := startMiniSocks5(t, map[string]string{"landing.invalid": "127.0.0.1"})
	plain := startMiniSocks5(t, nil)

	set := NewDialerSetFromLinksContext(context.Background(), newTransitTestOption(), map[string][]string{
		"sub_a": {"socks5://" + transit.addr() + "#transit"},
		"sub_b": {"socks5://landing.invalid:" + landingPort + "#landing"},
		"sub_c": {"socks5://" + plain.addr() + "#plain"},
	}, nil)
	t.Cleanup(func() { _ = set.Close() })

	aDialers, aAnnos, err := set.FilterAndAnnotate([][]*config_parser.Function{subtagFilter("sub_a")}, [][]*config_parser.Param{nil})
	require.NoError(t, err)
	groupA := NewDialerGroup(newTransitTestOption(), "a", aDialers, aAnnos,
		DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, func(bool, *dialer.NetworkType, bool) {})
	defer func() { _ = groupA.Close() }()

	d, a, err := set.FilterAndAnnotateWithDialerProxy(
		[][]*config_parser.Function{subtagFilter("sub_b"), subtagFilter("sub_c")},
		[][]*config_parser.Param{viaAnno("a"), nil}, "")
	require.NoError(t, err)
	chainOpt := newTransitTestOption()
	chainOpt.UpstreamDialer = NewTransitDialer(groupA)
	chainOpt.DialerProxyGroup = "a"
	res, err := BuildGroupMembers(context.Background(), "mixed", d, a, nil,
		func(string) (*dialer.GlobalOption, error) { return chainOpt, nil }, log)
	require.NoError(t, err)
	defer func() {
		for _, o := range res.Owned {
			_ = o.Close()
		}
	}()
	require.Equal(t, []memberView{{"landing", "a"}, {"plain", ""}}, viewOf(res.Dialers, res.Annotations))
	mixed := NewDialerGroup(newTransitTestOption(), "mixed", res.Dialers, res.Annotations,
		DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Select}, func(bool, *dialer.NetworkType, bool) {})
	defer func() { _ = mixed.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	get := func(member *dialer.Dialer) error {
		conn, err := member.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if _, err := io.WriteString(conn, "GET / HTTP/1.0\r\nHost: x\r\n\r\n"); err != nil {
			return err
		}
		body, err := io.ReadAll(conn)
		if err != nil {
			return err
		}
		if string(body) == "" || !strings.Contains(string(body), "hello from target") {
			return fmt.Errorf("unexpected body %q", body)
		}
		return nil
	}

	// The chained member goes dae -> transit -> landing -> target.
	require.NoError(t, get(mixed.Dialers[0]))
	_, transitDialed := transit.snapshot()
	landingAccepted, _ := landing.snapshot()
	require.Len(t, transitDialed, 1)
	require.Len(t, landingAccepted, 1)
	require.Equal(t, "landing.invalid:"+landingPort+" via "+landingAccepted[0], transitDialed[0])

	// The direct member of the same group never touches the transit.
	require.NoError(t, get(mixed.Dialers[1]))
	transitAccepted, _ := transit.snapshot()
	require.Len(t, transitAccepted, 1, "the direct member must not go through the transit")
	plainAccepted, plainDialed := plain.snapshot()
	require.Len(t, plainAccepted, 1)
	require.Contains(t, plainDialed[0], targetAddr)

	// Transit down: the chained member fails without going direct, the
	// direct member keeps working.
	_ = transit.ln.Close()
	aDialers[0].ReportUnavailableForced(&dialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}, errors.New("offline"))
	require.Error(t, get(mixed.Dialers[0]))
	landingAccepted, _ = landing.snapshot()
	require.Len(t, landingAccepted, 1)
	require.NoError(t, get(mixed.Dialers[1]))
}
