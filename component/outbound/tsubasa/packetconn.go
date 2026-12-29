/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 *
 * This package links github.com/AFK-in-RL/tsubasa, which is licensed under
 * PolyForm-Noncommercial-1.0.0. See README.md in this directory.
 */

package tsubasa

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// packetConn is dae's UDP conn over tsubasa: one datagram flow (OpenUDP) per
// destination, so that a full-cone endpoint that writes to several gets each
// one's replies from that one.
type packetConn struct {
	client *sharedClient
	target string // Write's and Read's destination: the dial's

	recv      chan datagram
	done      chan struct{}
	closeOnce sync.Once

	mu    sync.Mutex
	flows map[string]*udpFlow

	dlMu         sync.Mutex
	readDeadline time.Time
	dlChanged    chan struct{}

	domains sync.Map // host -> netip.Addr, for replies of flows opened to a name
}

type datagram struct {
	data []byte
	from netip.AddrPort
}

type udpFlow struct {
	addr string
	f    relay.DatagramFlow
}

var _ netproxy.PacketConn = (*packetConn)(nil)

func newPacketConn(c *sharedClient, target string) *packetConn {
	return &packetConn{
		client:    c,
		target:    target,
		recv:      make(chan datagram, 256),
		done:      make(chan struct{}),
		flows:     make(map[string]*udpFlow),
		dlChanged: make(chan struct{}),
	}
}

// flow returns the flow to addr, opening it if there is none.
func (pc *packetConn) flow(ctx context.Context, addr string) (*udpFlow, error) {
	pc.mu.Lock()
	if fl := pc.flows[addr]; fl != nil {
		pc.mu.Unlock()
		return fl, nil
	}
	pc.mu.Unlock()
	select {
	case <-pc.done:
		return nil, net.ErrClosed
	default:
	}
	f, err := retry(ctx, pc.client, func(c *relay.Client) (relay.DatagramFlow, error) { return c.OpenUDP(addr) })
	if err != nil {
		return nil, err
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	select {
	case <-pc.done:
		_ = f.Close()
		return nil, net.ErrClosed
	default:
	}
	if fl := pc.flows[addr]; fl != nil { // another write opened it meanwhile
		_ = f.Close()
		return fl, nil
	}
	fl := &udpFlow{addr: addr, f: f}
	pc.flows[addr] = fl
	go pc.read(fl)
	return fl, nil
}

func (pc *packetConn) drop(fl *udpFlow) {
	pc.mu.Lock()
	if pc.flows[fl.addr] == fl {
		delete(pc.flows, fl.addr)
	}
	pc.mu.Unlock()
	_ = fl.f.Close()
}

// source is the address replies of a flow to addr come from.
func (pc *packetConn) source(addr string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	// As dae's other protocols do for a flow to a name: the name's address,
	// by dae's datapath resolver, cached.
	m := protocol.Metadata{Type: protocol.MetadataTypeDomain, Hostname: host, Port: uint16(port)}
	return m.DomainIpMapping(&pc.domains)
}

func (pc *packetConn) read(fl *udpFlow) {
	defer pc.drop(fl)
	var from netip.AddrPort
	for {
		p, err := fl.f.ReadDatagram()
		if err != nil {
			return
		}
		if !from.IsValid() {
			if from, err = pc.source(fl.addr); err != nil {
				continue // this datagram is lost; the next tries again
			}
		}
		select {
		case pc.recv <- datagram{data: p, from: from}:
		case <-pc.done:
			return
		}
	}
}

func (pc *packetConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	for {
		pc.dlMu.Lock()
		deadline, changed := pc.readDeadline, pc.dlChanged
		pc.dlMu.Unlock()
		var expired <-chan time.Time
		var t *time.Timer
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(d)
			expired = t.C
		}
		select {
		case dg := <-pc.recv:
			stopTimer(t)
			return copy(p, dg.data), dg.from, nil
		case <-pc.done:
			stopTimer(t)
			return 0, netip.AddrPort{}, net.ErrClosed
		case <-expired:
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		case <-changed:
			stopTimer(t) // the deadline moved: wait for the new one
		}
	}
}

func stopTimer(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

func (pc *packetConn) Read(p []byte) (int, error) {
	n, _, err := pc.ReadFrom(p)
	return n, err
}

func (pc *packetConn) WriteTo(p []byte, addr string) (int, error) {
	ctx, cancel := netproxy.NewDialTimeoutContext()
	defer cancel()
	for attempt := 0; ; attempt++ {
		fl, err := pc.flow(ctx, addr)
		if err != nil {
			return 0, err
		}
		err = fl.f.SendDatagram(p)
		switch {
		case err == nil, errors.Is(err, relay.ErrDatagramTooLarge):
			// One too long for the session's packets is lost, as one past
			// a path's MTU would be.
			return len(p), nil
		case attempt == 0:
			pc.drop(fl) // the flow is over (the server let it go idle): a new one
		default:
			return 0, err
		}
	}
}

func (pc *packetConn) Write(p []byte) (int, error) { return pc.WriteTo(p, pc.target) }

func (pc *packetConn) Close() error {
	pc.closeOnce.Do(func() {
		close(pc.done)
		pc.mu.Lock()
		flows := pc.flows
		pc.flows = map[string]*udpFlow{}
		pc.mu.Unlock()
		for _, fl := range flows {
			_ = fl.f.Close()
		}
	})
	return nil
}

func (pc *packetConn) SetDeadline(t time.Time) error { return pc.SetReadDeadline(t) }

func (pc *packetConn) SetReadDeadline(t time.Time) error {
	pc.dlMu.Lock()
	pc.readDeadline = t
	close(pc.dlChanged)
	pc.dlChanged = make(chan struct{})
	pc.dlMu.Unlock()
	return nil
}

func (pc *packetConn) SetWriteDeadline(time.Time) error { return nil }
