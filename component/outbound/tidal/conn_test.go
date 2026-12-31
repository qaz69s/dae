/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package tidal

import (
	"net"
	"testing"
)

// Chained protocols (anytls TCP, shadowsocks_2022 UDP) assert net.Conn on the
// conn a Tidal transit returns.
var (
	_ net.Conn = (*tcpConn)(nil)
	_ net.Conn = (*udpConn)(nil)
)

func TestHostPortAddr(t *testing.T) {
	if a, ok := hostPortAddr("tcp", "1.2.3.4:443").(*net.TCPAddr); !ok || a.Port != 443 {
		t.Fatalf("ip tcp: %#v", a)
	}
	if a, ok := hostPortAddr("udp", "[2001:db8::1]:53").(*net.UDPAddr); !ok || a.Port != 53 {
		t.Fatalf("ip udp: %#v", a)
	}
	if a := hostPortAddr("tcp", "example.com:443"); a.String() != "example.com:443" || a.Network() != "tcp" {
		t.Fatalf("name: %v %v", a.Network(), a.String())
	}
}
