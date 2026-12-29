/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 *
 * This package links github.com/AFK-in-RL/tsubasa, which is licensed under
 * PolyForm-Noncommercial-1.0.0. See README.md in this directory.
 */

package tsubasa

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
)

// Scheme is the link scheme this package registers with dae.
const Scheme = "tsubasa"

// Link is a parsed tsubasa:// node link.
//
//	tsubasa://PASSWORD@host:port[,host2:port2]?look=quic&paths=2&fec=1#name
//
// It accepts the keys of tsubasa's own share-links (subscribe.Node.URI:
// transport, obfs, sni, look, hello, also, ip) plus client tuning keys
// (paths, fec, hop, keepalive, ...). PASSWORD is URL-encoded. Keys it does
// not know (such as ipv6=1, which some install scripts add) are ignored.
type Link struct {
	Name     string
	Password string
	Servers  []string // host:port, failover order

	Obfs       bool
	ObfsPrefix string // "", "none" or "tls"
	Look       string // "" or "quic"
	LookName   string
	TwoKeys    bool // hello=browser
	Also       []netip.AddrPort

	Paths     int
	FEC       relay.FECConfig
	CC        bool
	Hop       time.Duration
	Keepalive time.Duration
	MaxWire   int
	Window    string
	Policy    string
	Calibrate bool
	PMTU      bool
	Reorder   bool
	Rests     bool
	Verbose   bool

	// canonical is the link without its name: two links that differ only in
	// their names share one session.
	canonical string
}

// Address is the first server, as dae shows a node's address.
func (l *Link) Address() string { return l.Servers[0] }

func parseBool(key, v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s=%q: want 0 or 1", key, v)
}

// ParseLink parses a tsubasa:// link. Its errors never quote the password.
func ParseLink(link string) (*Link, error) {
	link = strings.TrimSpace(link)
	rest, ok := cutPrefixFold(link, Scheme+"://")
	if !ok {
		return nil, fmt.Errorf("tsubasa: not a %s:// link", Scheme)
	}
	l := &Link{
		Keepalive: 15 * time.Second,
		MaxWire:   1452,
		Calibrate: true,
		PMTU:      true,
		Reorder:   true,
		Rests:     true,
		// FEC is on unless the link says fec=0, as yamabiko sets it up for a
		// pasted link: tsubasa's share-links carry no fec key, and each end
		// adds repairs to what it sends by its own setting, so a server
		// without -fec is still fine to talk to.
		FEC: relay.FECConfig{Enabled: true, MaxGen: 16, ResidualTarget: 0.001, HARQ: true},
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		name, err := url.PathUnescape(rest[i+1:])
		if err != nil {
			name = rest[i+1:]
		}
		l.Name, rest = name, rest[:i]
	}
	rawQuery := ""
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest, rawQuery = rest[:i], rest[i+1:]
	}
	rest = strings.TrimSuffix(rest, "/")
	at := strings.LastIndexByte(rest, '@')
	if at < 0 {
		return nil, fmt.Errorf("tsubasa: the link has no password")
	}
	userinfo, hosts := rest[:at], rest[at+1:]
	pw, err := url.PathUnescape(userinfo)
	if err != nil {
		return nil, fmt.Errorf("tsubasa: the link's password is not URL-encoded")
	}
	if pw == "" {
		return nil, fmt.Errorf("tsubasa: the link has no password")
	}
	l.Password = pw
	for _, h := range strings.Split(hosts, ",") {
		h = strings.TrimSpace(h)
		host, port, err := net.SplitHostPort(h)
		if err != nil || host == "" {
			return nil, fmt.Errorf("tsubasa: server %q is not host:port", h)
		}
		if pn, err := strconv.Atoi(port); err != nil || pn <= 0 || pn > 0xffff {
			return nil, fmt.Errorf("tsubasa: server %q has a bad port", h)
		}
		l.Servers = append(l.Servers, net.JoinHostPort(host, port))
	}
	if len(l.Servers) == 0 {
		return nil, fmt.Errorf("tsubasa: the link has no server")
	}

	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, fmt.Errorf("tsubasa: the link's query does not parse")
	}
	get := func(keys ...string) (string, bool) {
		for _, k := range keys {
			if vs, ok := q[k]; ok && len(vs) > 0 {
				return vs[0], true
			}
		}
		return "", false
	}

	if v, ok := get("transport"); ok {
		switch strings.ToLower(v) {
		case "", "udp":
		case "tcp": // tsubasa's links before 312: the same server over UDP
		default:
			return nil, fmt.Errorf("tsubasa: transport=%s is not supported by dae (udp only)", v)
		}
	}
	if v, ok := get("via"); ok && v != "" {
		return nil, fmt.Errorf("tsubasa: relay chains (via) are not supported by dae")
	}
	if v, ok := get("obfs"); ok {
		switch strings.ToLower(v) {
		case "", "none", "0", "false", "off":
			l.ObfsPrefix = "none"
		case "tls":
			l.Obfs, l.ObfsPrefix = true, "tls"
		case "1", "true", "on":
			l.Obfs = true
		default:
			return nil, fmt.Errorf("tsubasa: obfs=%q: want none, tls or 1", v)
		}
		if !l.Obfs {
			l.ObfsPrefix = ""
		}
	}
	if v, ok := get("obfs-prefix"); ok {
		switch v = strings.ToLower(v); v {
		case "", "none", "tls":
			l.ObfsPrefix = v
		default:
			return nil, fmt.Errorf("tsubasa: obfs-prefix=%q: want none or tls", v)
		}
	}
	if v, ok := get("look"); ok {
		switch v = strings.ToLower(v); v {
		case "":
		case "quic":
			l.Look = v
		case "tls":
			return nil, fmt.Errorf("tsubasa: look=tls is for faketcp, which dae does not support")
		default:
			return nil, fmt.Errorf("tsubasa: look=%q: want quic", v)
		}
	}
	if l.Look != "" && l.Obfs {
		return nil, fmt.Errorf("tsubasa: look=%s takes the obfuscation's place; the link has both", l.Look)
	}
	if v, ok := get("look-name", "sni"); ok && l.Look != "" {
		l.LookName = v
	}
	if v, ok := get("hello"); ok {
		l.TwoKeys = strings.EqualFold(v, "browser")
	}
	if v, ok := get("also"); ok && v != "" {
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if a, err := netip.ParseAddr(s); err == nil {
				l.Also = append(l.Also, netip.AddrPortFrom(a.Unmap(), 0))
			} else if p, err := netip.ParseAddrPort(s); err == nil && p.Port() != 0 {
				l.Also = append(l.Also, netip.AddrPortFrom(p.Addr().Unmap(), p.Port()))
			} else {
				return nil, fmt.Errorf("tsubasa: also=%q: want IP addresses, or IP:PORT, by commas", v)
			}
		}
	}

	intParam := func(key string, dst *int, lo, hi int) error {
		v, ok := get(key)
		if !ok {
			return nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < lo || n > hi {
			return fmt.Errorf("tsubasa: %s=%q: want %d..%d", key, v, lo, hi)
		}
		*dst = n
		return nil
	}
	boolParam := func(key string, dst *bool) error {
		v, ok := get(key)
		if !ok {
			return nil
		}
		b, err := parseBool(key, v)
		if err != nil {
			return fmt.Errorf("tsubasa: %w", err)
		}
		*dst = b
		return nil
	}
	durParam := func(key string, dst *time.Duration) error {
		v, ok := get(key)
		if !ok {
			return nil
		}
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return fmt.Errorf("tsubasa: %s=%q: want a duration such as 15s", key, v)
		}
		*dst = d
		return nil
	}
	for _, err := range []error{
		intParam("paths", &l.Paths, 0, 64),
		boolParam("fec", &l.FEC.Enabled),
		intParam("fec-gen", &l.FEC.MaxGen, 1, 255),
		intParam("fec-min", &l.FEC.MinRedundancy, 0, 255),
		boolParam("harq", &l.FEC.HARQ),
		boolParam("cc", &l.CC),
		durParam("keepalive", &l.Keepalive),
		intParam("mtu", &l.MaxWire, 576, 65507),
		boolParam("calibrate", &l.Calibrate),
		boolParam("pmtu", &l.PMTU),
		boolParam("reorder", &l.Reorder),
		boolParam("rests", &l.Rests),
		boolParam("verbose", &l.Verbose),
	} {
		if err != nil {
			return nil, err
		}
	}
	if v, ok := get("fec-target"); ok {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 || f >= 1 {
			return nil, fmt.Errorf("tsubasa: fec-target=%q: want a fraction such as 0.001", v)
		}
		l.FEC.ResidualTarget = f
	}
	if v, ok := get("hop"); ok {
		if l.Hop, err = relay.ParseHop(v); err != nil {
			return nil, fmt.Errorf("tsubasa: hop=%q: %w", v, err)
		}
	}
	if v, ok := get("window"); ok {
		if _, err := relay.ParseWindowIPTotal(v); err != nil {
			return nil, fmt.Errorf("tsubasa: %w", err)
		}
		l.Window = v
	}
	if v, ok := get("policy"); ok {
		if _, err := relay.ParsePolicy(v); err != nil {
			return nil, fmt.Errorf("tsubasa: %w", err)
		}
		l.Policy = v
	}
	if l.Name == "" {
		l.Name = l.Servers[0]
	}

	// The canonical form: password, servers and sorted query, without a name.
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(url.QueryEscape(l.Password))
	b.WriteByte('@')
	b.WriteString(strings.Join(l.Servers, ","))
	for _, k := range keys {
		b.WriteByte('&')
		b.WriteString(url.QueryEscape(k))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(q.Get(k)))
	}
	l.canonical = b.String()
	return l, nil
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

// config is the relay client configuration the link asks for, under psk.
func (l *Link) config(psk []byte) (relay.Config, error) {
	win, err := relay.ParseWindowIPTotal(l.Window)
	if err != nil {
		return relay.Config{}, err
	}
	pol, err := relay.ParsePolicy(l.Policy)
	if err != nil {
		return relay.Config{}, err
	}
	cfg := relay.Config{
		PSK:        psk,
		Win:        win,
		MaxWire:    l.MaxWire,
		Policy:     pol,
		Calibrate:  l.Calibrate,
		FEC:        l.FEC,
		CC:         l.CC,
		Measure:    l.CC,
		Obfs:       l.Obfs,
		ObfsPrefix: l.ObfsPrefix,
		Look:       l.Look,
		LookName:   l.LookName,
		TwoKeys:    l.TwoKeys,
		Also:       l.Also,
		Transport:  "udp",
		Reorder:    l.Reorder,
		Paths:      l.Paths,
		Hop:        l.Hop,
		Rests:      l.Rests,
	}
	cfg.Calib.DiscoverMTU = l.PMTU
	return cfg, nil
}
