/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 *
 * This package links github.com/qaz69s/Tidal.
 */

// tidal:// share links:
//
//	tidal://PASSWORD@HOST:PORT?sni=NAME&pin=SHA256&mode=auto|quic|tcp&cc=bbr|cubic|brutal:MBPS&pktfec=0#NAME
package tidal

import (
	"strings"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/qaz69s/Tidal/tunnel"
)

func init() {
	dialer.FromLinkRegister("tidal", NewTidal)
}

func NewTidal(option *dialer.ExtraOption, nextDialer netproxy.Dialer, link string) (netproxy.Dialer, *dialer.Property, error) {
	if !strings.HasPrefix(link, "tidal://") {
		return nil, nil, dialer.InvalidParameterErr
	}
	l, err := tunnel.ParseLink(link)
	if err != nil {
		return nil, nil, err
	}
	allowInsecure := option != nil && option.AllowInsecure
	cfg, err := l.ClientConfig(allowInsecure)
	if err != nil {
		return nil, nil, err
	}
	d, err := New(nextDialer, cfg)
	if err != nil {
		return nil, nil, err
	}
	return d, &dialer.Property{Name: l.Name, Address: l.Server, Protocol: "tidal", Link: link}, nil
}
