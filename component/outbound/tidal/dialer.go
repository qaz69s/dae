/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 *
 * This package links github.com/qaz69s/Tidal.
 */

// Package tidal is a dae outbound (netproxy.Dialer) for the Tidal protocol
// (https://github.com/qaz69s/Tidal): QUIC with BBR and packet-level FEC,
// falling back to TCP/TLS where UDP is blocked.
package tidal

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/qaz69s/Tidal/proto"
	"github.com/qaz69s/Tidal/tunnel"
)

// Dialer dials through a Tidal server. One Tidal client (one QUIC or TCP
// connection, multiplexing every stream) is kept per socket mark.
type Dialer struct {
	next netproxy.Dialer
	cfg  tunnel.ClientConfig

	mu      sync.Mutex
	clients map[string]*tunnel.Client
}

// New returns a Dialer; cfg comes from tunnel.Link.ClientConfig. Sockets to
// the server are opened through next, so firewall marks and chains apply.
func New(next netproxy.Dialer, cfg tunnel.ClientConfig) (*Dialer, error) {
	if cfg.Server == "" || cfg.Password == "" {
		return nil, errors.New("tidal: server and password required")
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Dialer{next: next, cfg: cfg, clients: map[string]*tunnel.Client{}}, nil
}

func (d *Dialer) UnwrapDialer() netproxy.Dialer { return d.next }

func (d *Dialer) client(mn netproxy.MagicNetwork) (*tunnel.Client, error) {
	udpNet := netproxy.MagicNetwork{Network: "udp", Mark: mn.Mark, IPVersion: mn.IPVersion}.Encode()
	tcpNet := netproxy.MagicNetwork{Network: "tcp", Mark: mn.Mark, Mptcp: mn.Mptcp, IPVersion: mn.IPVersion}.Encode()
	key := udpNet + "|" + tcpNet
	d.mu.Lock()
	defer d.mu.Unlock()
	if c := d.clients[key]; c != nil {
		return c, nil
	}
	cfg := d.cfg
	server := cfg.Server
	cfg.ListenPacket = func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		c, err := d.next.DialContext(ctx, udpNet, server)
		if err != nil {
			return nil, nil, err
		}
		pc, ok := c.(netproxy.PacketConn)
		if !ok {
			_ = c.Close()
			return nil, nil, errors.New("tidal: next dialer did not return a packet conn")
		}
		ra := serverUDPAddr(c, server)
		return &packetConn{pc}, ra, nil
	}
	cfg.DialTCPConn = func(ctx context.Context) (net.Conn, error) {
		c, err := d.next.DialContext(ctx, tcpNet, server)
		if err != nil {
			return nil, err
		}
		if nc, ok := c.(net.Conn); ok {
			return nc, nil
		}
		return &netproxy.FakeNetConn{Conn: c, LAddr: &net.TCPAddr{}, RAddr: &net.TCPAddr{}}, nil
	}
	c, err := tunnel.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	d.clients[key] = c
	return c, nil
}

// serverUDPAddr gives QUIC an address for the server. The packet conn from
// next is already aimed at the server, so the address is only a label; a
// resolvable one is used when possible.
func serverUDPAddr(c netproxy.Conn, server string) net.Addr {
	if nc, ok := c.(interface{ RemoteAddr() net.Addr }); ok {
		if a, ok := nc.RemoteAddr().(*net.UDPAddr); ok && a != nil && a.IP != nil {
			return a
		}
	}
	if a, err := net.ResolveUDPAddr("udp", server); err == nil {
		return a
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

// packetConn adapts netproxy.PacketConn to net.PacketConn for QUIC. Every
// datagram goes to the server, which the underlying conn is connected to.
type packetConn struct{ netproxy.PacketConn }

func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := p.PacketConn.ReadFrom(b)
	return n, net.UDPAddrFromAddrPort(a), err
}

func (p *packetConn) WriteTo(b []byte, a net.Addr) (int, error) {
	return p.PacketConn.WriteTo(b, a.String())
}

func (p *packetConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

func parseTarget(addr string) (proto.Addr, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return proto.Addr{}, err
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn < 0 || pn > 65535 {
		return proto.Addr{}, errors.New("tidal: bad port in " + addr)
	}
	return proto.Addr{Host: host, Port: uint16(pn)}, nil
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	mn, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	target, err := parseTarget(addr)
	if err != nil {
		return nil, err
	}
	cl, err := d.client(*mn)
	if err != nil {
		return nil, err
	}
	switch mn.Network {
	case "tcp":
		s, err := cl.DialTCP(ctx, target)
		if err != nil {
			return nil, err
		}
		return &tcpConn{TCPStream: s, remote: addr}, nil
	case "udp":
		u := &udpConn{target: target, in: make(chan udpPacket, 256), closed: make(chan struct{})}
		assoc, err := cl.OpenUDP(ctx, u.deliver)
		if err != nil {
			return nil, err
		}
		u.assoc = assoc
		go func() {
			select {
			case <-assoc.Done():
				_ = u.Close()
			case <-u.closed:
			}
		}()
		return u, nil
	default:
		return nil, net.UnknownNetworkError(mn.Network)
	}
}

// Close closes every Tidal client of this dialer.
func (d *Dialer) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, c := range d.clients {
		_ = c.Close()
		delete(d.clients, k)
	}
	return nil
}

type tcpConn struct {
	*tunnel.TCPStream
	remote string
}

func (c *tcpConn) CloseWrite() error { return c.TCPStream.CloseWrite() }

// LocalAddr and RemoteAddr make tcpConn a net.Conn. Protocols chained on top
// of a Tidal transit (dialer_proxy), such as anytls, require one.
func (c *tcpConn) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (c *tcpConn) RemoteAddr() net.Addr { return hostPortAddr("tcp", c.remote) }

// hostPortAddr gives a net.Addr for host:port without resolving it: an IP
// literal becomes a *net.TCPAddr / *net.UDPAddr, a domain keeps its name.
func hostPortAddr(network, hostport string) net.Addr {
	if ap, err := netip.ParseAddrPort(hostport); err == nil {
		if network == "udp" {
			return net.UDPAddrFromAddrPort(ap)
		}
		return net.TCPAddrFromAddrPort(ap)
	}
	return nameAddr{network: network, addr: hostport}
}

type nameAddr struct{ network, addr string }

func (a nameAddr) Network() string { return a.network }
func (a nameAddr) String() string  { return a.addr }

type udpPacket struct {
	b    []byte
	from netip.AddrPort
}

// udpConn is one UDP association: full cone, any destination per packet.
type udpConn struct {
	assoc  *tunnel.UDPAssoc
	target proto.Addr
	in     chan udpPacket

	mu       sync.Mutex
	deadline time.Time
	closed   chan struct{}
	once     sync.Once
}

func (u *udpConn) deliver(a proto.Addr, p []byte) {
	ap, err := netip.ParseAddrPort(net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))))
	if err != nil {
		if ips, rerr := net.LookupIP(a.Host); rerr == nil && len(ips) > 0 {
			ip, _ := netip.AddrFromSlice(ips[0])
			ap = netip.AddrPortFrom(ip.Unmap(), a.Port)
		}
	}
	select {
	case u.in <- udpPacket{append([]byte(nil), p...), ap}:
	default: // receiver too slow: drop, as UDP would
	}
}

func (u *udpConn) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	u.mu.Lock()
	dl := u.deadline
	u.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, netip.AddrPort{}, timeoutErr{}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case p := <-u.in:
		return copy(b, p.b), p.from, nil
	case <-u.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	case <-timeout:
		return 0, netip.AddrPort{}, timeoutErr{}
	}
}

func (u *udpConn) Read(b []byte) (int, error) {
	n, _, err := u.ReadFrom(b)
	return n, err
}

func (u *udpConn) WriteTo(b []byte, addr string) (int, error) {
	a, err := parseTarget(addr)
	if err != nil {
		return 0, err
	}
	if err := u.assoc.WriteTo(b, a); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (u *udpConn) Write(b []byte) (int, error) {
	if err := u.assoc.WriteTo(b, u.target); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (u *udpConn) Close() error {
	u.once.Do(func() {
		close(u.closed)
		_ = u.assoc.Close()
	})
	return nil
}

// LocalAddr and RemoteAddr make udpConn a net.Conn, which shadowsocks_2022
// asserts on its UDP underlay when chained behind a Tidal transit.
func (u *udpConn) LocalAddr() net.Addr { return &net.UDPAddr{} }
func (u *udpConn) RemoteAddr() net.Addr {
	return hostPortAddr("udp", net.JoinHostPort(u.target.Host, strconv.Itoa(int(u.target.Port))))
}

func (u *udpConn) SetDeadline(t time.Time) error { return u.SetReadDeadline(t) }
func (u *udpConn) SetReadDeadline(t time.Time) error {
	u.mu.Lock()
	u.deadline = t
	u.mu.Unlock()
	return nil
}
func (u *udpConn) SetWriteDeadline(time.Time) error { return nil }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }
