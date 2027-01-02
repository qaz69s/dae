/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package fakeip

import (
	"net"
	"net/netip"

	dnsmessage "github.com/miekg/dns"
)

const (
	soaNs   = "fakeip.dae."
	soaMbox = "hostmaster.fakeip.dae."
)

// Answer synthesizes the reply of the fake-ip upstream to query.
//
//   - A gets the domain's fake IPv4 address.
//   - AAAA gets its fake IPv6 address when the pool has an IPv6 range, and
//     an empty NOERROR answer otherwise, so clients use the IPv4 one.
//   - PTR for an address of the pool gets the mapped domain.
//   - Every other type gets an empty NOERROR answer. NXDOMAIN would be wrong:
//     it says the name does not exist at all, and resolvers cache that for
//     every type, including A.
//
// Empty answers carry a SOA whose minimum is the pool's TTL, so negative
// caching lasts no longer than a positive answer would.
func (p *Pool) Answer(query *dnsmessage.Msg) *dnsmessage.Msg {
	resp := new(dnsmessage.Msg)
	if query == nil || len(query.Question) == 0 {
		resp.Rcode = dnsmessage.RcodeFormatError
		resp.Response = true
		return resp
	}
	resp.SetReply(query)
	resp.RecursionAvailable = true
	if opt := query.IsEdns0(); opt != nil {
		resp.SetEdns0(opt.UDPSize(), false)
	}
	q := query.Question[0]
	ttl := p.TTL()
	hdr := dnsmessage.RR_Header{Name: q.Name, Class: dnsmessage.ClassINET, Ttl: ttl}
	if q.Qclass == dnsmessage.ClassINET {
		switch q.Qtype {
		case dnsmessage.TypeA:
			addr4, _ := p.Allocate(q.Name)
			hdr.Rrtype = dnsmessage.TypeA
			resp.Answer = append(resp.Answer, &dnsmessage.A{Hdr: hdr, A: net.IP(addr4.AsSlice())})
		case dnsmessage.TypeAAAA:
			if p.HasInet6() {
				_, addr6 := p.Allocate(q.Name)
				hdr.Rrtype = dnsmessage.TypeAAAA
				resp.Answer = append(resp.Answer, &dnsmessage.AAAA{Hdr: hdr, AAAA: net.IP(addr6.AsSlice())})
			}
		case dnsmessage.TypePTR:
			if addr, ok := parseReverseName(q.Name); ok {
				if domain, ok := p.Lookup(addr); ok {
					hdr.Rrtype = dnsmessage.TypePTR
					resp.Answer = append(resp.Answer, &dnsmessage.PTR{Hdr: hdr, Ptr: dnsmessage.Fqdn(domain)})
				}
			}
		}
	}
	if len(resp.Answer) == 0 {
		resp.Ns = append(resp.Ns, &dnsmessage.SOA{
			Hdr:     dnsmessage.RR_Header{Name: q.Name, Rrtype: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, Ttl: ttl},
			Ns:      soaNs,
			Mbox:    soaMbox,
			Serial:  1,
			Refresh: 1800,
			Retry:   900,
			Expire:  604800,
			Minttl:  ttl,
		})
	}
	return resp
}

func parseReverseName(name string) (netip.Addr, bool) {
	ip := net.ParseIP(reverseToAddr(dnsmessage.CanonicalName(name)))
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// reverseToAddr turns an in-addr.arpa / ip6.arpa name into an address
// string, or returns "" when it is not a complete reverse name.
func reverseToAddr(name string) string {
	const v4 = ".in-addr.arpa."
	const v6 = ".ip6.arpa."
	labels := dnsmessage.SplitDomainName(name)
	switch {
	case len(name) > len(v4) && name[len(name)-len(v4):] == v4:
		if len(labels) != 6 {
			return ""
		}
		return labels[3] + "." + labels[2] + "." + labels[1] + "." + labels[0]
	case len(name) > len(v6) && name[len(name)-len(v6):] == v6:
		if len(labels) != 34 {
			return ""
		}
		buf := make([]byte, 0, 39)
		for i := 31; i >= 0; i-- {
			if len(labels[i]) != 1 {
				return ""
			}
			buf = append(buf, labels[i][0])
			if i%4 == 0 && i != 0 {
				buf = append(buf, ':')
			}
		}
		return string(buf)
	}
	return ""
}
