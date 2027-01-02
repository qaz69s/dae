/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	stderrors "errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	componentdns "github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/fakeip"
	ob "github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/outbound/netproxy"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

const fakeIPTestRange = "198.18.0.0/15"

func acquireTestFakeIPPool(t *testing.T) *fakeip.Pool {
	t.Helper()
	u, _ := url.Parse("fakeip://fakeip?inet4_range=" + fakeIPTestRange)
	cfg, err := fakeip.ParseURL(u)
	if err != nil {
		t.Fatal(err)
	}
	return fakeip.Acquire(cfg)
}

// buildFakeIPMatcher lowers
//
//	dip(198.18.0.0/15) -> direct     (what dip(geoip:private) expands to)
//	domain(suffix: example.com) -> proxy
//	fallback: direct
//
// with the fake-ip punt injected, through the production builder.
func buildFakeIPMatcher(t *testing.T) (firstKernelOutbound uint8, matcher *RoutingMatcher) {
	t.Helper()
	rules := []*config_parser.RoutingRule{
		{
			AndFunctions: []*config_parser.Function{{Name: consts.Function_Ip, Params: []*config_parser.Param{{Val: fakeIPTestRange}}}},
			Outbound:     config_parser.Function{Name: "direct"},
		},
		{
			AndFunctions: []*config_parser.Function{{Name: consts.Function_Domain, Params: []*config_parser.Param{{Key: "suffix", Val: "example.com"}}}},
			Outbound:     config_parser.Function{Name: "proxy"},
		},
	}
	rules = routing.InjectFakeIPPunt(rules, []netip.Prefix{netip.MustParsePrefix(fakeIPTestRange)})
	program, err := routing.NewNormalizedProgram(rules, config.FunctionOrString("direct"))
	if err != nil {
		t.Fatalf("NewNormalizedProgram: %v", err)
	}
	builder, err := NewRoutingMatcherBuilderFromProgram(logrus.New(), program, map[string]uint8{
		"direct": uint8(consts.OutboundDirect),
		"block":  uint8(consts.OutboundBlock),
		"proxy":  uint8(consts.OutboundUserDefinedMin),
	}, nil)
	if err != nil {
		t.Fatalf("NewRoutingMatcherBuilderFromProgram: %v", err)
	}
	snapshot := builder.KernspaceSnapshot()
	if len(snapshot.rules) == 0 {
		t.Fatal("empty kernel-space projection")
	}
	firstKernelOutbound = snapshot.rules[0].Outbound
	matcher, err = builder.BuildUserspace()
	if err != nil {
		t.Fatalf("BuildUserspace: %v", err)
	}
	return firstKernelOutbound, matcher
}

func TestFakeIPPuntKernelLineAndUserspaceRouting(t *testing.T) {
	acquireTestFakeIPPool(t)
	firstKernelOutbound, matcher := buildFakeIPMatcher(t)

	// Kernel space: the punt comes first, so no dip rule can claim a fake
	// address before the control plane sees it.
	if got := firstKernelOutbound; got != uint8(consts.OutboundControlPlaneRouting) {
		t.Fatalf("first kernel-space match set outbound = %d, want the control-plane punt", got)
	}

	match := func(dst, domain string) consts.OutboundIndex {
		t.Helper()
		out, _, _, err := matcher.Match([16]uint8{}, netip.MustParseAddr(dst).As16(), 40000, 443,
			consts.IpVersion_4, consts.L4ProtoType_TCP, domain, [16]uint8{}, 0, [16]uint8{})
		if err != nil {
			t.Fatalf("Match(%s, %q): %v", dst, domain, err)
		}
		return out
	}
	// Userspace: dip() never matches a fake address, the domain decides.
	if got := match("198.18.0.10", "www.example.com"); got != consts.OutboundUserDefinedMin {
		t.Fatalf("fake dst with proxied domain routed to %v, want proxy", got)
	}
	if got := match("198.18.0.10", "other.org"); got != consts.OutboundDirect {
		t.Fatalf("fake dst with other domain routed to %v, want fallback direct", got)
	}
	// Other dip rules work as usual for real addresses.
	if got := match("8.8.8.8", "www.example.com"); got != consts.OutboundUserDefinedMin {
		t.Fatalf("real dst routed to %v", got)
	}
}

type stubLookupDialer struct {
	netproxy.Dialer
	addrs []net.IPAddr
	hosts []string
}

func (d *stubLookupDialer) LookupIPAddr(_ context.Context, _ string, host string) ([]net.IPAddr, error) {
	d.hosts = append(d.hosts, host)
	return d.addrs, nil
}

func newFakeIPDialControlPlane(t *testing.T, directGroup, proxyGroup *ob.DialerGroup) *ControlPlane {
	t.Helper()
	_, matcher := buildFakeIPMatcher(t)
	outbounds := make([]*ob.DialerGroup, int(consts.OutboundUserDefinedMin)+1)
	outbounds[consts.OutboundDirect] = directGroup
	outbounds[consts.OutboundBlock] = directGroup
	outbounds[consts.OutboundUserDefinedMin] = proxyGroup
	cp := &ControlPlane{
		controlPlaneGenerationState: controlPlaneGenerationState{
			outbounds:      outbounds,
			routingMatcher: matcher,
		},
		soMarkFromDae: 0x100,
		ctx:           context.Background(),
	}
	cp.log = logrus.New()
	return cp
}

func TestFakeIPChooseProxyDialerNeverDialsFakeAddress(t *testing.T) {
	pool := acquireTestFakeIPPool(t)
	fake4, _ := pool.Allocate("www.example.com.")
	other4, _ := pool.Allocate("other.org")

	directGroup := newTestFixedOutboundGroup(newTestEndpointDialer())
	proxyDialer, _ := newTestEndpointErrorDialer("socks5", "192.0.2.1:1080", stderrors.New("unused"))
	proxyGroup := newTestFixedOutboundGroup(proxyDialer)
	cp := newFakeIPDialControlPlane(t, directGroup, proxyGroup)
	lookup := &stubLookupDialer{addrs: []net.IPAddr{
		{IP: net.ParseIP("198.18.3.3")}, // a fake answer from a resolver that loops back to dae
		{IP: net.ParseIP("93.184.216.34")},
	}}
	cp.directDialer = lookup

	src := netip.MustParseAddrPort("192.168.1.10:50000")
	for _, network := range []string{"tcp", "udp"} {
		// Proxied domain: the proxy gets the domain, never the fake address.
		res, err := cp.chooseProxyDialer(&proxyDialParam{
			Outbound: consts.OutboundControlPlaneRouting,
			Src:      src,
			Dest:     netip.AddrPortFrom(fake4, 443),
			Network:  network,
		})
		if err != nil {
			t.Fatalf("%s proxy: %v", network, err)
		}
		if res.OutboundIndex != consts.OutboundUserDefinedMin || res.DialTarget != "www.example.com:443" || res.SniffedDomain != "www.example.com" {
			t.Fatalf("%s proxy: outbound=%v target=%q domain=%q", network, res.OutboundIndex, res.DialTarget, res.SniffedDomain)
		}

		// Direct: a real address of the domain, fake answers discarded.
		// The kernel result (direct via dip) must be ignored too.
		res, err = cp.chooseProxyDialer(&proxyDialParam{
			Outbound: consts.OutboundDirect,
			Src:      src,
			Dest:     netip.AddrPortFrom(other4, 443),
			Network:  network,
		})
		if err != nil {
			t.Fatalf("%s direct: %v", network, err)
		}
		if res.OutboundIndex != consts.OutboundDirect || res.DialTarget != "93.184.216.34:443" {
			t.Fatalf("%s direct: outbound=%v target=%q", network, res.OutboundIndex, res.DialTarget)
		}
	}
	// The real address is cached on the mapping: one lookup for both dials.
	if len(lookup.hosts) != 1 || lookup.hosts[0] != "other.org" {
		t.Fatalf("lookups = %v, want one for other.org", lookup.hosts)
	}

	// An unmapped fake address without a sniffed domain is refused.
	_, err := cp.chooseProxyDialer(&proxyDialParam{
		Outbound: consts.OutboundControlPlaneRouting,
		Src:      src,
		Dest:     netip.MustParseAddrPort("198.19.250.250:443"),
		Network:  "tcp",
	})
	if !stderrors.Is(err, errFakeIPUnmapped) {
		t.Fatalf("unmapped fake dst: err = %v, want errFakeIPUnmapped", err)
	}
	// ...but a sniffed domain rescues it.
	res, err := cp.chooseProxyDialer(&proxyDialParam{
		Outbound: consts.OutboundControlPlaneRouting,
		Domain:   "sniffed.example.com",
		Src:      src,
		Dest:     netip.MustParseAddrPort("198.19.250.250:443"),
		Network:  "tcp",
	})
	if err != nil || res.DialTarget != "sniffed.example.com:443" {
		t.Fatalf("sniffed rescue: %v %+v", err, res)
	}

	// A direct domain that only resolves to fake addresses fails closed.
	lookup.addrs = []net.IPAddr{{IP: net.ParseIP("198.18.9.9")}}
	only, _ := pool.Allocate("loop.test")
	_, err = cp.chooseProxyDialer(&proxyDialParam{
		Outbound: consts.OutboundControlPlaneRouting,
		Src:      src,
		Dest:     netip.AddrPortFrom(only, 443),
		Network:  "tcp",
	})
	if !stderrors.Is(err, errFakeIPNoRealAddr) {
		t.Fatalf("fake-only resolution: err = %v, want errFakeIPNoRealAddr", err)
	}
}

func TestFakeIPUpstreamResolutionSkipsDialing(t *testing.T) {
	u, _ := url.Parse("fakeip://fakeip?inet4_range=" + fakeIPTestRange)
	upstream, err := componentdns.NewUpstream(context.Background(), u, "udp", nil)
	if err != nil {
		t.Fatalf("NewUpstream without a bootstrap resolver: %v", err)
	}
	if !upstream.IsFakeIP() || upstream.FakeIP == nil {
		t.Fatalf("fakeip upstream not recognized: %+v", upstream)
	}
	q := new(dnsmessage.Msg)
	q.SetQuestion("a.example.net.", dnsmessage.TypeA)
	data, _ := q.Pack()
	res, err := resolveFakeIPUpstream(upstream, data)
	if err != nil {
		t.Fatal(err)
	}
	if res.upstreamIndex != consts.DnsResponseOutboundIndex_Accept || res.dialArgument != nil {
		t.Fatalf("resolution: %+v", res)
	}
	a, ok := res.response.Answer[0].(*dnsmessage.A)
	if !ok {
		t.Fatalf("answer: %v", res.response)
	}
	addr, _ := netip.AddrFromSlice(a.A.To4())
	if d, _, _ := fakeip.Lookup(addr); d != "a.example.net" {
		t.Fatalf("answer %v maps to %q", addr, d)
	}
	if !strings.HasPrefix(upstream.String(), "fakeip://") {
		t.Fatalf("String() = %q", upstream.String())
	}
}
