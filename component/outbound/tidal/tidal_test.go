/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 *
 * This package links github.com/qaz69s/Tidal.
 */

package tidal_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	_ "github.com/daeuniverse/dae/component/outbound/tidal"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/qaz69s/Tidal/tunnel"
)

func startServer(t *testing.T) (addr, pin string) {
	cert, _, err := tunnel.SelfSigned("tidal.test")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := tunnel.NewServer(tunnel.ServerConfig{Listen: "127.0.0.1:0", Password: "pw",
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Close() })
	leaf := cert.Certificate[0]
	return srv.Addr().String(), tunnel.CertPin(leaf)
}

func echoTCP(t *testing.T) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func echoUDP(t *testing.T) string {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(b[:n], a)
		}
	}()
	return pc.LocalAddr().String()
}

func TestTidalLink(t *testing.T) {
	addr, pin := startServer(t)
	for _, mode := range []string{"quic", "tcp"} {
		link := "tidal://pw@" + addr + "?sni=tidal.test&pin=" + pin + "&mode=" + mode + "#test-" + mode
		d, prop, err := dialer.NewNetproxyDialerFromLink(direct.SymmetricDirect, &dialer.ExtraOption{}, link)
		if err != nil {
			t.Fatal(err)
		}
		if prop.Protocol != "tidal" || prop.Name != "test-"+mode {
			t.Fatalf("property %+v", prop)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		// TCP
		c, err := d.DialContext(ctx, "tcp", echoTCP(t))
		if err != nil {
			t.Fatalf("%s tcp dial: %v", mode, err)
		}
		msg := bytes.Repeat([]byte("tidal"), 100000)
		go func() { _, _ = c.Write(msg) }()
		got := make([]byte, len(msg))
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%s tcp echo: %v", mode, err)
		}
		_ = c.Close()
		// UDP
		u, err := d.DialContext(ctx, "udp", echoUDP(t))
		if err != nil {
			t.Fatalf("%s udp dial: %v", mode, err)
		}
		ok := 0
		for i := 0; i < 20; i++ {
			_, _ = u.Write([]byte("ping"))
			_ = u.SetReadDeadline(time.Now().Add(2 * time.Second))
			b := make([]byte, 100)
			if n, err := u.Read(b); err == nil && string(b[:n]) == "ping" {
				ok++
			}
		}
		_ = u.Close()
		if ok < 18 {
			t.Fatalf("%s udp: %d/20 echoed", mode, ok)
		}
		t.Logf("%s: tcp 500 kB echo ok, udp %d/20", mode, ok)
		cancel()
	}
}
