/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package tsubasa

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
)

// TestParseLinkScriptFormat: the links the qaz69s/bash tsubasa.sh install
// script prints (obfs=tls, ipv6=1, no fec key) have FEC on, as yamabiko gives
// a pasted link, and ipv6=1 changes nothing.
func TestParseLinkScriptFormat(t *testing.T) {
	l, err := ParseLink("tsubasa://p%40w%2Bx@203.0.113.7:23456?obfs=tls&ipv6=1#my%20node")
	if err != nil {
		t.Fatal(err)
	}
	if !l.FEC.Enabled || !l.FEC.HARQ || l.FEC.MaxGen != 16 || l.FEC.ResidualTarget != 0.001 {
		t.Fatalf("FEC %+v: want on by default", l.FEC)
	}
	if !l.Obfs || l.ObfsPrefix != "tls" || l.Password != "p@w+x" || l.Name != "my node" || l.Servers[0] != "203.0.113.7:23456" {
		t.Fatalf("parsed %+v", l)
	}
	l2, err := ParseLink("tsubasa://p%40w%2Bx@203.0.113.7:23456?obfs=tls#my%20node")
	if err != nil {
		t.Fatal(err)
	}
	c1, err := l.config([]byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := l2.config([]byte("k"))
	if !reflect.DeepEqual(c1, c2) {
		t.Fatalf("ipv6=1 changed the config:\n%+v\n%+v", c1, c2)
	}
	for _, off := range []string{"fec=0", "fec=false", "fec=off"} {
		l, err := ParseLink("tsubasa://pw@203.0.113.7:23456?" + off)
		if err != nil {
			t.Fatal(err)
		}
		if l.FEC.Enabled {
			t.Fatalf("%s: FEC still on", off)
		}
	}
	if l, _ := ParseLink("tsubasa://pw@203.0.113.7:23456?fec=1"); !l.FEC.Enabled {
		t.Fatal("fec=1: FEC off")
	}
}

func TestParseLink(t *testing.T) {
	l, err := ParseLink("tsubasa://p%40ss%3Aw@example.com:15300,10.0.0.2:15301?paths=2&fec=1&obfs=1&hop=15m&keepalive=20s#node%201")
	if err != nil {
		t.Fatal(err)
	}
	if l.Password != "p@ss:w" || l.Name != "node 1" || len(l.Servers) != 2 || l.Servers[1] != "10.0.0.2:15301" {
		t.Fatalf("parsed %+v", l)
	}
	if l.Paths != 2 || !l.FEC.Enabled || !l.Obfs || l.Hop != 15*time.Minute || l.Keepalive != 20*time.Second {
		t.Fatalf("parsed %+v", l)
	}
	// tsubasa-tun -link output
	l, err = ParseLink("tsubasa://secret@1.2.3.4:15300?hello=browser&ip=10.9.0.2%2F24&look=quic&sni=www.example.com#1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if l.Look != "quic" || !l.TwoKeys || l.LookName != "www.example.com" || l.Obfs {
		t.Fatalf("parsed %+v", l)
	}
	l2, _ := ParseLink("tsubasa://secret@1.2.3.4:15300?hello=browser&ip=10.9.0.2%2F24&look=quic&sni=www.example.com#other")
	if l.canonical != l2.canonical {
		t.Fatal("the name changed the canonical link")
	}
	for _, bad := range []string{
		"tsubasa://1.2.3.4:15300",
		"tsubasa://pw@1.2.3.4",
		"tsubasa://pw@1.2.3.4:15300?transport=faketcp",
		"tsubasa://pw@1.2.3.4:15300?via=x",
		"tsubasa://pw@1.2.3.4:15300?look=quic&obfs=tls",
		"tsubasa://pw@1.2.3.4:15300?paths=x",
	} {
		if _, err := ParseLink(bad); err == nil {
			t.Errorf("%s: no error", bad)
		} else if strings.Contains(err.Error(), "pw") {
			t.Errorf("%s: error quotes the password: %v", bad, err)
		}
	}
}

// startServer runs a tsubasa server with streams in this process, on
// loopback, and lets its streams reach loopback targets.
func startServer(t *testing.T, password string) string {
	t.Helper()
	wire, err := relay.ListenWire("127.0.0.1:0", "udp", false)
	if err != nil {
		t.Fatal(err)
	}
	up, _ := net.ResolveUDPAddr("udp", "127.0.0.1:9") // nothing goes there: all is streams
	var d net.Dialer
	cfg := relay.Config{
		PSK:     pskOf(password),
		MaxWire: 1452,
		Streams: true,
		Reorder: true,
		Idle:    2 * time.Minute,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := relay.NewServer(wire, up, cfg)
	go func() { _ = srv.Run(ctx) }()
	t.Cleanup(func() { cancel(); _ = wire.Close() })
	return wire.LocalAddr().String()
}

func newTestDialer(t *testing.T, link string) netproxy.Dialer {
	t.Helper()
	d, p, err := D.NewNetproxyDialerFromLink(direct.SymmetricDirect, &D.ExtraOption{}, link)
	if err != nil {
		t.Fatal(err)
	}
	if p.Protocol != Scheme {
		t.Fatalf("protocol %q", p.Protocol)
	}
	t.Cleanup(func() { _ = d.(interface{ Close() error }).Close() })
	return d
}

func udpEcho(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a server and derives a key with Argon2id")
	}
	const password = "test-password"
	server := startServer(t, password)

	body := bytes.Repeat([]byte("tsubasa "), 1<<17) // 1 MiB
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	defer web.Close()
	echo1, echo2 := udpEcho(t), udpEcho(t)

	for _, tc := range []struct{ name, query string }{
		{"plain", "calibrate=0"},
		{"obfs-paths-fec", "calibrate=0&obfs=1&paths=2&fec=1"},
		{"quic-look", "look=quic&look-name=www.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := fmt.Sprintf("%s://%s@%s?%s#%s", Scheme, url.PathEscape(password), server, tc.query, tc.name)
			d := newTestDialer(t, link)

			// TCP: an HTTP GET over a stream.
			hc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, err := d.DialContext(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					return c.(net.Conn), nil
				},
			}}
			start := time.Now()
			resp, err := hc.Get(web.URL)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("GET: %d bytes, %v", len(got), err)
			}
			t.Logf("GET 1 MiB in %v (session included)", time.Since(start))

			// UDP: echo, and a second destination on the same conn (full cone).
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := d.DialContext(ctx, "udp", echo1.LocalAddr().String())
			if err != nil {
				t.Fatalf("dial udp: %v", err)
			}
			pc := c.(netproxy.PacketConn)
			defer pc.Close()
			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := pc.Write([]byte("one")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 2048)
			n, from, err := pc.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "echo:one" || from.String() != echo1.LocalAddr().String() {
				t.Fatalf("udp echo: %q from %v, %v", buf[:n], from, err)
			}
			if _, err := pc.WriteTo([]byte("two"), echo2.LocalAddr().String()); err != nil {
				t.Fatal(err)
			}
			n, from, err = pc.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "echo:two" || from.String() != echo2.LocalAddr().String() {
				t.Fatalf("udp echo 2: %q from %v, %v", buf[:n], from, err)
			}
			// The read deadline holds.
			_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, _, err := pc.ReadFrom(buf); err == nil {
				t.Fatal("read past its deadline")
			}
		})
	}
}

func TestSharedSession(t *testing.T) {
	l, _ := ParseLink("tsubasa://pw@127.0.0.1:1#a")
	l2, _ := ParseLink("tsubasa://pw@127.0.0.1:1#b")
	a, b := acquireClient(l, nil), acquireClient(l2, nil)
	if a != b {
		t.Fatal("two names of one link have two sessions")
	}
	a.release()
	clientsMu.Lock()
	_, kept := clients[a.key]
	clientsMu.Unlock()
	if !kept {
		t.Fatal("released while a dialer still holds it")
	}
	b.release()
	clientsMu.Lock()
	_, kept = clients[a.key]
	clientsMu.Unlock()
	if kept {
		t.Fatal("kept with no dialer")
	}
}

// TestExternalServer dials through a real server, such as
//
//	tsubasa-tun -mode server -streams -tun-addr 10.9.0.1/24 -password PW
//
// TSUBASA_E2E_LINK is the link, TSUBASA_E2E_URL an http URL the server can
// reach, TSUBASA_E2E_UDP a UDP echo (host:port) it can reach, and
// TSUBASA_E2E_MARK, if set, the socket mark (needs CAP_NET_ADMIN).
func TestExternalServer(t *testing.T) {
	link := os.Getenv("TSUBASA_E2E_LINK")
	if link == "" {
		t.Skip("TSUBASA_E2E_LINK is not set")
	}
	if m := os.Getenv("TSUBASA_E2E_MARK"); m != "" {
		mark, err := strconv.ParseUint(m, 0, 32)
		if err != nil {
			t.Fatal(err)
		}
		SetSocketMark(uint32(mark))
		defer SetSocketMark(0)
	}
	d := newTestDialer(t, link)
	if u := os.Getenv("TSUBASA_E2E_URL"); u != "" {
		hc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := d.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return c.(net.Conn), nil
			},
		}}
		resp, err := hc.Get(u)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("GET: %s, %d bytes, %v", resp.Status, n, err)
		}
		t.Logf("GET %s: %s, %d bytes", u, resp.Status, n)
	}
	if target := os.Getenv("TSUBASA_E2E_UDP"); target != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := d.DialContext(ctx, "udp", target)
		if err != nil {
			t.Fatal(err)
		}
		pc := c.(netproxy.PacketConn)
		defer pc.Close()
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := pc.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("udp: %v", err)
		}
		t.Logf("udp: %q from %v", buf[:n], from)
	}
}

func TestMarkControl(t *testing.T) {
	defer SetSocketMark(0)
	SetSocketMark(0)
	if currentMarkControl("udp", "", nil) != nil {
		t.Fatal("no mark, and the control did something")
	}
	if os.Geteuid() != 0 {
		t.Skip("setting SO_MARK needs CAP_NET_ADMIN")
	}
	for _, want := range []int{0x100, 0x2b} {
		SetSocketMark(uint32(want)) // what a socket opened after a reload carries
		lc := net.ListenConfig{Control: currentMarkControl}
		pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rc, _ := pc.(*net.UDPConn).SyscallConn()
		var mark int
		_ = rc.Control(func(fd uintptr) { mark, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, 36 /* SO_MARK */) })
		pc.Close()
		if mark != want {
			t.Fatalf("SO_MARK %#x, want %#x", mark, want)
		}
	}
}

// TestMarkChangeEndsSession: a dae reload that changes so_mark_from_dae ends
// the sessions whose sockets carry the old mark (the new dae would capture
// their wire again and loop it through the node); the next dial starts one
// again. Found in an end-to-end run of dae on a real kernel.
func TestMarkChangeEndsSession(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a server and derives a key with Argon2id")
	}
	defer SetSocketMark(0)
	SetSocketMark(0)
	server := startServer(t, "mark-pw")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	d := newTestDialer(t, fmt.Sprintf("%s://mark-pw@%s?calibrate=0#m", Scheme, server))
	dial := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c, err := d.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2)
		if _, err := io.ReadFull(c.(net.Conn), buf); err != nil || string(buf) != "hi" {
			t.Fatalf("echo %q %v", buf, err)
		}
	}
	dial()
	sc := d.(*Dialer).client
	sc.mu.Lock()
	first := sc.cur
	sc.mu.Unlock()
	if first == nil {
		t.Fatal("no session after a dial")
	}
	SetSocketMark(0) // the same mark again (a reload that keeps it): kept
	sc.mu.Lock()
	kept := sc.cur == first
	sc.mu.Unlock()
	if !kept {
		t.Fatal("a reload with the same mark ended the session")
	}
	mark := uint32(0)
	if os.Geteuid() == 0 {
		mark = 0x2b
	}
	SetSocketMark(mark + 1) // another mark: the session goes
	sc.mu.Lock()
	gone := sc.cur == nil
	sc.mu.Unlock()
	if !gone {
		t.Fatal("the session with the old mark is still the link's")
	}
	select {
	case <-first.app.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the old session was not stopped")
	}
	if mark == 0 {
		SetSocketMark(0) // unprivileged: back to no mark, to dial again
	}
	dial()
	sc.mu.Lock()
	second := sc.cur
	sc.mu.Unlock()
	if second == nil || second == first || second.mark != socketMark.Load() {
		t.Fatalf("no new session with the mark in effect: %+v", second)
	}
}
