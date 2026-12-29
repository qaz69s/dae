/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 *
 * This package links github.com/AFK-in-RL/tsubasa, which is licensed under
 * PolyForm-Noncommercial-1.0.0. See README.md in this directory.
 */

// Package tsubasa is a dae outbound for tsubasa servers (tsubasa-tun -mode
// server -streams): TCP goes on the session's reliable streams, UDP on its
// datagram streams. One session per link is shared by all its connections.
package tsubasa

import (
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/AFK-in-RL/tsubasa/relay"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

func init() {
	D.FromLinkRegister(Scheme, NewDialerFromLink)
}

// Dialer dials through the link's shared tsubasa session.
type Dialer struct {
	link      *Link
	client    *sharedClient
	closeOnce sync.Once
}

// NewDialerFromLink is the dae FromLinkCreator for tsubasa:// links. The
// session's own sockets are opened by tsubasa, not by nextDialer: they carry
// dae's socket mark (SetSocketMark), and nextDialer is used only to resolve
// the servers' names. A tsubasa node therefore has to be the first hop of a
// chain.
func NewDialerFromLink(_ *D.ExtraOption, nextDialer netproxy.Dialer, link string) (netproxy.Dialer, *D.Property, error) {
	l, err := ParseLink(link)
	if err != nil {
		return nil, nil, err
	}
	d := &Dialer{link: l, client: acquireClient(l, nextDialer)}
	return d, &D.Property{
		Name:     l.Name,
		Address:  l.Address(),
		Protocol: Scheme,
		Link:     link,
	}, nil
}

// DialContext opens a stream ("tcp") or a datagram flow ("udp") to addr.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	mn, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = netproxy.NewDialTimeoutContextFrom(ctx)
		defer cancel()
	}
	switch mn.Network {
	case "tcp", "tcp4", "tcp6":
		conn, err := retry(ctx, d.client, func(c *relay.Client) (net.Conn, error) { return c.OpenStream(addr) })
		if err != nil {
			return nil, fmt.Errorf("tsubasa: open stream to %s: %w", addr, err)
		}
		return conn, nil
	case "udp", "udp4", "udp6":
		pc := newPacketConn(d.client, addr)
		// Open the first flow now, so that a node whose session cannot be
		// had fails the dial, as dae's health checks expect.
		if _, err := pc.flow(ctx, addr); err != nil {
			_ = pc.Close()
			return nil, fmt.Errorf("tsubasa: open udp to %s: %w", addr, err)
		}
		return pc, nil
	default:
		return nil, fmt.Errorf("tsubasa: unsupported network %q", mn.Network)
	}
}

// Close lets the link's session go once no dialer of it is left.
func (d *Dialer) Close() error {
	d.closeOnce.Do(d.client.release)
	return nil
}
