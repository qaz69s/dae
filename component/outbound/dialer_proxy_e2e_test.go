/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/stretchr/testify/require"
)

// miniSocks5 is a no-auth SOCKS5 CONNECT server for the chain test. Domain
// targets are resolved only through hosts, so a name in hosts is reachable
// through this server and nowhere else.
type miniSocks5 struct {
	ln    net.Listener
	hosts map[string]string

	mu       sync.Mutex
	accepted []string // remote addresses of accepted client connections
	dialed   []string // requested target -> local address of the outgoing socket
}

func startMiniSocks5(t *testing.T, hosts map[string]string) *miniSocks5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &miniSocks5{ln: ln, hosts: hosts}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *miniSocks5) addr() string { return s.ln.Addr().String() }

func (s *miniSocks5) snapshot() (accepted, dialed []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.accepted...), append([]string(nil), s.dialed...)
}

func (s *miniSocks5) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	s.mu.Lock()
	s.accepted = append(s.accepted, c.RemoteAddr().String())
	s.mu.Unlock()
	buf := make([]byte, 262)
	if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 1 {
		return
	}
	var host string
	switch buf[3] {
	case 1:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 4:
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	case 3:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		n := int(buf[0])
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			return
		}
		host = string(buf[:n])
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(buf[:2])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dialHost := host
	if _, err := netip.ParseAddr(host); err != nil {
		mapped, ok := s.hosts[host]
		if !ok {
			_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0}) // host unreachable
			return
		}
		dialHost = mapped
	}
	up, err := net.DialTimeout("tcp", net.JoinHostPort(dialHost, strconv.Itoa(int(port))), 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = up.Close() }()
	s.mu.Lock()
	s.dialed = append(s.dialed, target+" via "+up.LocalAddr().String())
	s.mu.Unlock()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

// TestDialerProxyEndToEndThroughLocalSocks5 runs dae's own dialer layer (no
// eBPF): a landing socks5 node whose server name resolves only on the
// transit server, chained behind a transit group of one socks5 node.
func TestDialerProxyEndToEndThroughLocalSocks5(t *testing.T) {
	// Target: an HTTP server that reports who connected.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "hello from target")
	}))
	defer target.Close()

	landing := startMiniSocks5(t, nil)
	_, landingPort, _ := net.SplitHostPort(landing.addr())
	// "landing.invalid" can only be resolved by the transit server.
	transit := startMiniSocks5(t, map[string]string{"landing.invalid": "127.0.0.1"})
	landingLink := "socks5://landing.invalid:" + landingPort

	transitNode := newLinkDialer(t, "socks5://"+transit.addr())
	transitGroup := NewDialerGroup(newTransitTestOption(), "transit", []*dialer.Dialer{transitNode},
		newEmptyAnnotations(1), DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinMovingAverageLatencies},
		func(bool, *dialer.NetworkType, bool) {})
	defer func() { _ = transitGroup.Close() }()

	// The same landing node, once direct (as in an ordinary group) and once
	// chained: separate instances.
	direct := newLinkDialer(t, landingLink)
	option := newTransitTestOption()
	option.UpstreamDialer = NewTransitDialer(transitGroup)
	option.DialerProxyGroup = transitGroup.Name
	chained, err := dialer.NewChainedDialer(context.Background(), option, direct)
	require.NoError(t, err)
	defer func() { _ = chained.Close() }()
	require.NotSame(t, direct, chained)
	require.Equal(t, direct.Property().Name, chained.Property().Name)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Direct: the landing server name does not resolve here.
	if c, err := direct.DialContext(ctx, "tcp", target.Listener.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("direct landing dial unexpectedly succeeded; the test cannot prove the chain")
	}

	// Chained: HTTP through landing <- transit, as a health check does.
	u, err := url.Parse(target.URL + "/")
	require.NoError(t, err)
	ok, err := chained.HttpCheck(ctx, dialer.IdxTcp4, &netutils.URL{URL: u}, netip.MustParseAddr("127.0.0.1"), http.MethodGet, 0, false)
	require.NoError(t, err)
	require.True(t, ok)

	// Plain data through the chain.
	conn, err := chained.DialContext(ctx, "tcp", target.Listener.Addr().String())
	require.NoError(t, err)
	_, err = io.WriteString(conn, "GET / HTTP/1.0\r\nHost: x\r\n\r\n")
	require.NoError(t, err)
	body, err := io.ReadAll(conn)
	require.NoError(t, err)
	_ = conn.Close()
	require.Contains(t, string(body), "hello from target")

	// The transit server opened every connection to the landing server, and
	// the landing server's clients are exactly those transit sockets.
	_, transitDialed := transit.snapshot()
	landingAccepted, landingDialed := landing.snapshot()
	require.NotEmpty(t, transitDialed)
	require.Len(t, landingAccepted, len(transitDialed))
	for i, entry := range transitDialed {
		require.Equal(t, "landing.invalid:"+landingPort+" via "+landingAccepted[i], entry)
	}
	for _, entry := range landingDialed {
		require.Contains(t, entry, target.Listener.Addr().String())
	}

	// Transit server goes away: the chained node fails, it never goes direct.
	_ = transit.ln.Close()
	transitNode.ReportUnavailableForced(&dialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}, errors.New("offline"))
	before := len(landingAccepted)
	_, err = chained.DialContext(ctx, "tcp", target.Listener.Addr().String())
	require.Error(t, err)
	landingAccepted, _ = landing.snapshot()
	require.Len(t, landingAccepted, before)
}
