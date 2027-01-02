/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	stderrors "errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/fakeip"
	"golang.org/x/sync/singleflight"
)

// errFakeIPUnmapped is returned for a connection to a fake-ip address that
// has no mapped domain (typically one handed out before dae restarted) and
// whose domain could not be sniffed either. Dialing the fake address itself
// can never reach the intended host, so the connection is refused.
var errFakeIPUnmapped = stderrors.New("fake-ip address has no mapped domain")

// errFakeIPNoRealAddr is returned when a fake-ip connection is routed to a
// direct outbound and the real address of its domain cannot be resolved.
var errFakeIPNoRealAddr = stderrors.New("no real address for fake-ip domain")

const fakeIPDirectResolveTimeout = 5 * time.Second

// fakeIPResolveGroup collapses concurrent real-address lookups of one domain
// (a page opening many connections at once) into a single query.
var fakeIPResolveGroup singleflight.Group

// fakeIPTarget describes a connection whose destination is a fake-ip
// address.
type fakeIPTarget struct {
	domain string
	// pool is nil when the domain came from sniffing because the address
	// had no mapping.
	pool *fakeip.Pool
}

// lookupFakeIPTarget reports whether dst is a fake-ip address and, if so,
// the domain the connection is for. The pool's mapping wins over a sniffed
// domain; the sniffed one is only used for an unmapped address.
func lookupFakeIPTarget(dst netip.Addr, sniffed string) (target fakeIPTarget, fake bool, err error) {
	if !fakeip.Enabled() {
		return fakeIPTarget{}, false, nil
	}
	domain, pool, fake := fakeip.Lookup(dst)
	if !fake {
		return fakeIPTarget{}, false, nil
	}
	if domain != "" {
		return fakeIPTarget{domain: domain, pool: pool}, true, nil
	}
	if sniffed != "" && !isIPLikeDomain(sniffed) {
		return fakeIPTarget{domain: sniffed}, true, nil
	}
	return fakeIPTarget{}, true, fmt.Errorf("%w: %v", errFakeIPUnmapped, dst)
}

// isFakeIPAddr reports whether addr lies in any fake-ip range.
func isFakeIPAddr(addr netip.Addr) bool {
	return fakeip.Enabled() && fakeip.IsFake(addr)
}

// fakeIPDomainForDst returns the mapped domain of a fake-ip destination, or
// "" for any other address.
func fakeIPDomainForDst(dst netip.Addr) string {
	if !fakeip.Enabled() {
		return ""
	}
	domain, _, _ := fakeip.Lookup(dst)
	return domain
}

// resolveFakeIPDirectAddr returns a real address of the domain behind a
// fake-ip connection that is routed to a direct (non-proxy) dialer. A direct
// dial must never go to the fake address, and dialing the domain would hand
// it to the host's resolver, which may well be dae itself (dns.bind, or a
// local forwarder pointing at dae) and answer with the fake address again.
// So the domain is resolved here, with addresses in any fake range discarded:
// through global.bootstrap_resolver when configured, else through the direct
// dialer's resolver, which marks its queries so dae does not intercept them.
//
// prefer picks the address family when both exist.
func (c *ControlPlane) resolveFakeIPDirectAddr(target fakeIPTarget, prefer consts.IpVersionStr) (netip.Addr, error) {
	now := time.Now()
	var addr4, addr6 netip.Addr
	cached := false
	if target.pool != nil {
		addr4, addr6, cached = target.pool.CachedRealAddrs(target.domain, now)
	}
	if !cached {
		v, err, _ := fakeIPResolveGroup.Do(target.domain, func() (any, error) {
			ctx := c.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			ctx, cancel := context.WithTimeout(ctx, fakeIPDirectResolveTimeout)
			defer cancel()
			a4, a6, err := c.lookupFakeIPRealAddrs(ctx, target.domain)
			return [2]netip.Addr{a4, a6}, err
		})
		if err != nil {
			return netip.Addr{}, err
		}
		pair := v.([2]netip.Addr)
		addr4, addr6 = pair[0], pair[1]
		if target.pool != nil {
			target.pool.StoreRealAddrs(target.domain, addr4, addr6, now)
		}
	}
	first, second := addr4, addr6
	if prefer == consts.IpVersionStr_6 {
		first, second = addr6, addr4
	}
	if first.IsValid() {
		return first, nil
	}
	if second.IsValid() {
		return second, nil
	}
	return netip.Addr{}, fmt.Errorf("%w: %v", errFakeIPNoRealAddr, target.domain)
}

func (c *ControlPlane) lookupFakeIPRealAddrs(ctx context.Context, domain string) (addr4, addr6 netip.Addr, err error) {
	network := common.MagicNetwork("udp", c.soMarkFromDae, c.mptcp)
	var errs []error
	if len(c.bootstrapResolvers) > 0 {
		ip46, err4, err6 := c.resolveIp46WithBootstrapResolvers(ctx, domain, network, true, resolveIp46ForRealDomainProbe)
		if ip46 != nil {
			addr4, addr6 = realAddrOrZero(ip46.Ip4), realAddrOrZero(ip46.Ip6)
		}
		if addr4.IsValid() || addr6.IsValid() {
			return addr4, addr6, nil
		}
		errs = append(errs, fmt.Errorf("bootstrap resolver: %w", stderrors.Join(err4, err6)))
	}
	var addrs []net.IPAddr
	var lookupErr error
	if resolver, ok := c.directDialer.(interface {
		LookupIPAddr(ctx context.Context, network, host string) ([]net.IPAddr, error)
	}); ok {
		addrs, lookupErr = resolver.LookupIPAddr(ctx, network, domain)
	} else {
		addrs, lookupErr = net.DefaultResolver.LookupIPAddr(ctx, domain)
	}
	for _, a := range addrs {
		addr, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		addr = realAddrOrZero(addr.Unmap())
		switch {
		case addr.Is4() && !addr4.IsValid():
			addr4 = addr
		case addr.Is6() && !addr6.IsValid():
			addr6 = addr
		}
	}
	if addr4.IsValid() || addr6.IsValid() {
		return addr4, addr6, nil
	}
	switch {
	case lookupErr != nil:
		errs = append(errs, fmt.Errorf("system resolver: %w", lookupErr))
	case len(addrs) > 0:
		errs = append(errs, fmt.Errorf("system resolver answered only fake-ip addresses (set global.bootstrap_resolver to a real DNS server)"))
	default:
		errs = append(errs, fmt.Errorf("system resolver: no A/AAAA record"))
	}
	return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: %v: %w", errFakeIPNoRealAddr, domain, stderrors.Join(errs...))
}

// realAddrOrZero drops invalid, unspecified and fake-ip addresses.
func realAddrOrZero(addr netip.Addr) netip.Addr {
	if !addr.IsValid() || addr.IsUnspecified() || fakeip.IsFake(addr) {
		return netip.Addr{}
	}
	return addr
}
