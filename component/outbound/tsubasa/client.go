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
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/daeuniverse/outbound/netproxy"
)

// socketMark is dae's so_mark_from_dae: every socket the tsubasa client opens
// to its server carries it, so dae's eBPF programs let the wire out instead of
// capturing it again.
var socketMark atomic.Uint32

// SetSocketMark sets the mark put on the sockets the tsubasa clients open.
// dae calls it with its effective so_mark_from_dae, on every (re)load. When
// the mark changes, sessions whose sockets carry the old one are ended: a
// dae reloaded with another so_mark_from_dae no longer recognises those as its
// own, captures their wire again and sends it through the node itself (a
// loop). Such a session starts again, with the new mark, on its next dial.
func SetSocketMark(mark uint32) {
	if socketMark.Swap(mark) == mark {
		return
	}
	clientsMu.Lock()
	all := make([]*sharedClient, 0, len(clients))
	for _, c := range clients {
		all = append(all, c)
	}
	clientsMu.Unlock()
	for _, c := range all {
		c.mu.Lock()
		if c.cur != nil && c.cur.mark != mark {
			c.cur.stop()
			c.cur = nil
		}
		c.mu.Unlock()
	}
}

// currentMarkControl marks a socket with the mark in effect when the socket is
// opened, so that a session reconnecting on its own (new paths, a failover)
// never opens one with a mark dae has since stopped using.
func currentMarkControl(network, address string, rc syscall.RawConn) error {
	if mark := socketMark.Load(); mark != 0 {
		return netproxy.SoMarkControl(rc, int(mark))
	}
	return nil
}

// errNoStreams is a session up with a server that takes no streams.
var errNoStreams = errors.New("tsubasa: the server takes no streams: run it as tsubasa-tun -mode server -streams")

// pskCache holds derived keys: Argon2id takes 64 MiB and a noticeable moment,
// and a password is derived once per process.
var pskCache sync.Map // password -> []byte

func pskOf(password string) []byte {
	if k, ok := pskCache.Load(password); ok {
		return k.([]byte)
	}
	k := crypto.DerivePSK(password)
	actual, _ := pskCache.LoadOrStore(password, k)
	return actual.([]byte)
}

// lookupIPDialer is what dae's base dialers offer for resolving names with
// dae's own resolver.
type lookupIPDialer interface {
	LookupIPAddr(ctx context.Context, network, host string) ([]net.IPAddr, error)
}

// noPackets is the client's application side: dae carries nothing as packets
// (everything goes on streams), so reads wait until they are woken.
type noPackets struct {
	wake   chan struct{}
	closed chan struct{}
	once   sync.Once
}

func newNoPackets() *noPackets {
	return &noPackets{wake: make(chan struct{}, 1), closed: make(chan struct{})}
}

func (p *noPackets) ReadPacket() ([]byte, error) {
	select {
	case <-p.wake:
	case <-p.closed:
	}
	return nil, relay.ErrNoPacket
}

func (p *noPackets) WritePacket([]byte) error { return nil }

func (p *noPackets) WakeRead() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *noPackets) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

// session is one running relay client and what it was started under.
type session struct {
	client *relay.Client
	app    *noPackets
	cancel context.CancelFunc
	ready  chan struct{} // closed once Start has returned
	err    error         // Start's, valid once ready is closed
	mark   uint32        // the socket mark in effect when it started
}

func (s *session) stop() {
	s.cancel()
	_ = s.app.Close()
}

// failed reports whether the session is of no further use.
func (s *session) failed() bool {
	select {
	case <-s.ready:
		if s.err != nil {
			return true
		}
	default:
		return false
	}
	select {
	case <-s.client.WireClosed():
		return true
	default:
		return false
	}
}

// sharedClient is the one tsubasa session of a link, shared by every dialer
// made from it (dae makes several of one node, and dials many connections on
// each). It starts on the first dial and starts again if it ended.
type sharedClient struct {
	key  string
	link *Link
	next netproxy.Dialer // for resolving the servers' names with dae's resolver

	mu   sync.Mutex
	refs int
	cur  *session
}

var (
	clientsMu sync.Mutex
	clients   = map[string]*sharedClient{}
)

func acquireClient(l *Link, next netproxy.Dialer) *sharedClient {
	key := fmt.Sprintf("%s|mark=%d", l.canonical, socketMark.Load())
	clientsMu.Lock()
	defer clientsMu.Unlock()
	c := clients[key]
	if c == nil {
		c = &sharedClient{key: key, link: l, next: next}
		clients[key] = c
	}
	c.mu.Lock()
	c.refs++
	c.next = next // the newest dialer's: dae replaces older generations
	c.mu.Unlock()
	return c
}

func (c *sharedClient) release() {
	clientsMu.Lock()
	defer clientsMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refs--; c.refs > 0 {
		return
	}
	if clients[c.key] == c {
		delete(clients, c.key)
	}
	if c.cur != nil {
		c.cur.stop()
		c.cur = nil
	}
}

// resolve turns the link's servers into addresses, with dae's resolver where
// the base dialer has one.
func (c *sharedClient) resolve(ctx context.Context) ([]*net.UDPAddr, error) {
	var out []*net.UDPAddr
	var lastErr error
	for _, s := range c.link.Servers {
		host, portStr, _ := net.SplitHostPort(s)
		port, _ := netip.ParseAddrPort("0.0.0.0:" + portStr)
		if ip, err := netip.ParseAddr(host); err == nil {
			out = append(out, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), port.Port())))
			continue
		}
		var addrs []net.IPAddr
		var err error
		if r, ok := c.next.(lookupIPDialer); ok {
			addrs, err = r.LookupIPAddr(ctx, "udp", host)
		} else {
			addrs, err = net.DefaultResolver.LookupIPAddr(ctx, host)
		}
		if err != nil || len(addrs) == 0 {
			lastErr = fmt.Errorf("tsubasa: resolve %s: %w", host, err)
			continue
		}
		pick := addrs[0]
		for _, a := range addrs { // IPv4 first: it is what most servers listen on
			if a.IP.To4() != nil {
				pick = a
				break
			}
		}
		ip, _ := netip.AddrFromSlice(pick.IP)
		out = append(out, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), port.Port())))
	}
	if len(out) == 0 {
		if lastErr == nil {
			lastErr = errors.New("tsubasa: no server")
		}
		return nil, lastErr
	}
	return out, nil
}

// start begins a session in the background (c.mu held).
func (c *sharedClient) start(ctx context.Context) (*session, error) {
	servers, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	cfg, err := c.link.config(pskOf(c.link.Password))
	if err != nil {
		return nil, err
	}
	cfg.Control = currentMarkControl
	if c.link.Verbose {
		cfg.Logger = log.New(os.Stderr, "tsubasa["+c.link.Name+"] ", log.LstdFlags|log.Lmsgprefix)
		cfg.Calib.Logger = cfg.Logger
	}
	app := newNoPackets()
	var client *relay.Client
	if c.link.Via == "" {
		if err := cfg.Validate(); err != nil {
			return nil, fmt.Errorf("tsubasa: %w", err)
		}
		client = relay.NewPacketClient(app, servers, cfg, c.link.Keepalive)
	} else {
		// A chain that carries the session, as tsubasa-tun -via sets it up:
		// the wire's settings are for the hop to the first relay, under the
		// chain's key (its sockets carry dae's mark through cfg.Control); the
		// session inside, under the server's key, goes through it with no
		// socket of its own, in datagrams of what one hop carries less the
		// chain's framing.
		hop := cfg
		hop.PSK = pskOf(c.link.Via)
		if err := hop.Validate(); err != nil {
			return nil, fmt.Errorf("tsubasa: the hop to the first relay: %w", err)
		}
		inner := cfg
		inner.MaxWire, _ = relay.CarriedSizes(cfg.MostUp())
		client = relay.NewCarriedClientVia(app, servers, hop, inner, c.link.Keepalive)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	s := &session{
		client: client,
		app:    app,
		cancel: cancel,
		ready:  make(chan struct{}),
		mark:   socketMark.Load(),
	}
	go func() {
		// Start returns once the session is up, retrying the handshake until
		// runCtx ends; the session's goroutines run until runCtx ends.
		s.err = s.client.Start(runCtx)
		close(s.ready)
	}()
	return s, nil
}

// get returns a session that is up and carries streams, starting one if
// there is none, and waits for it no longer than ctx.
func (c *sharedClient) get(ctx context.Context) (*relay.Client, error) {
	c.mu.Lock()
	if c.refs <= 0 {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if c.cur != nil && c.cur.failed() {
		c.cur.stop()
		c.cur = nil
	}
	if c.cur == nil {
		s, err := c.start(ctx)
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		c.cur = s
	}
	s := c.cur
	c.mu.Unlock()

	select {
	case <-s.ready:
	case <-ctx.Done():
		return nil, fmt.Errorf("tsubasa: no session with %s yet: %w", c.link.Address(), ctx.Err())
	}
	if s.err != nil {
		return nil, fmt.Errorf("tsubasa: %w", s.err)
	}
	// Between sessions (a hop, a failover) the client briefly has none; a
	// server that takes no streams never has them.
	grace := time.NewTimer(3 * time.Second)
	defer grace.Stop()
	for !s.client.StreamsAvailable() {
		select {
		case <-ctx.Done():
			return nil, errNoStreams
		case <-grace.C:
			return nil, errNoStreams
		case <-time.After(20 * time.Millisecond):
		}
	}
	return s.client, nil
}

// retry runs open until it succeeds, ctx ends, or it fails with something
// other than the momentary absence of a session.
func retry[T any](ctx context.Context, c *sharedClient, open func(*relay.Client) (T, error)) (T, error) {
	var zero T
	for {
		cl, err := c.get(ctx)
		if err != nil {
			return zero, err
		}
		v, err := open(cl)
		if !errors.Is(err, relay.ErrNoStreams) {
			return v, err
		}
		select {
		case <-ctx.Done():
			return zero, errNoStreams
		case <-time.After(20 * time.Millisecond):
		}
	}
}
