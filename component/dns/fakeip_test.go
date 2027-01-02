/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"context"
	"net/url"
	"testing"

	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/sirupsen/logrus"
)

func parseDnsConfig(t *testing.T, upstreams string) *config.Config {
	t.Helper()
	sections, err := config_parser.Parse(`global {}
dns {
	upstream {
` + upstreams + `
	}
	routing {
		request {
			qname(suffix: cn) -> alidns
			fallback: fakeip
		}
		response {
			fallback: accept
		}
	}
}
routing {
	fallback: direct
}
`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	conf, err := config.New(sections)
	if err != nil {
		t.Fatalf("config.New: %v", err)
	}
	return conf
}

func TestFakeIPUpstreamNeedsNoBootstrapResolver(t *testing.T) {
	conf := parseDnsConfig(t, `alidns: 'udp://223.5.5.5:53'
		fakeip: 'fakeip://fakeip?inet4_range=198.18.0.0/15'`)
	d, err := New(&conf.Dns, &NewOption{Logger: logrus.New(), UpstreamResolverNetwork: "udp"})
	if err != nil {
		t.Fatalf("dns.New: %v", err)
	}
	// No bootstrap resolver: a non-IP host would be refused for any other
	// scheme, but fakeip:// never dials its host.
	if err := d.CheckUpstreamsFormat(); err != nil {
		t.Fatalf("CheckUpstreamsFormat: %v", err)
	}
	upstream, ok, err := d.UpstreamByName(context.Background(), "fakeip")
	if err != nil || !ok || !upstream.IsFakeIP() {
		t.Fatalf("fakeip upstream: %v %v %+v", err, ok, upstream)
	}
	pools, err := AcquireFakeIPPools(&conf.Dns)
	if err != nil || len(pools) != 1 || pools[0] != upstream.FakeIP {
		t.Fatalf("AcquireFakeIPPools must return the upstream's own pool: %v %v", err, pools)
	}
}

func TestFakeIPUpstreamRejectsBadOptions(t *testing.T) {
	for _, raw := range []string{
		"fakeip://x?inet4_range=nonsense",
		"fakeip://x?ttl=0",
		"fakeip://x?unknown=1",
	} {
		u, _ := url.Parse(raw)
		if _, _, _, _, err := ParseRawUpstream(u); err == nil {
			t.Errorf("%s: expected an error", raw)
		}
	}
	bad := parseDnsConfig(t, `alidns: 'udp://223.5.5.5:53'
		fakeip: 'fakeip://fakeip?ttl=0'`)
	if err := ValidateFakeIPUpstreams(&bad.Dns); err == nil {
		t.Fatal("ValidateFakeIPUpstreams accepted ttl=0")
	}
	u, _ := url.Parse("fakeip://198.18.0.1")
	scheme, _, port, _, err := ParseRawUpstream(u)
	if err != nil || scheme != UpstreamScheme_Fakeip || port != 53 {
		t.Fatalf("ParseRawUpstream: %v %v %v", scheme, port, err)
	}
}

func TestFakeIPUpstreamsRejectOverlappingRanges(t *testing.T) {
	for _, tc := range []struct {
		upstreams string
		ok        bool
	}{
		{`fakeip: 'fakeip://fakeip'
		fakeip2: 'fakeip://other?inet4_range=198.18.0.0/15'`, true},
		{`fakeip: 'fakeip://fakeip'
		fakeip2: 'fakeip://other?inet4_range=10.99.0.0/16'`, true},
		{`fakeip: 'fakeip://fakeip'
		fakeip2: 'fakeip://other?inet4_range=198.18.0.0/16'`, false},
		{`fakeip: 'fakeip://fakeip'
		fakeip2: 'fakeip://other?inet6_range=fc00::/18'`, false},
	} {
		conf := parseDnsConfig(t, `alidns: 'udp://223.5.5.5:53'
		`+tc.upstreams)
		err := ValidateFakeIPUpstreams(&conf.Dns)
		if (err == nil) != tc.ok {
			t.Errorf("%s: ok=%v, err=%v", tc.upstreams, tc.ok, err)
		}
	}
}
