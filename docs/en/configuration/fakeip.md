# Fake IP: `fakeip://` DNS upstream

A `fakeip://` upstream answers DNS queries itself, with addresses from a reserved range, instead of asking a server. Only the names that `dns.routing.request` sends to it get fake addresses; every other name is resolved as usual. When a client connects to a fake address, dae routes the connection by the domain it stands for and dials that domain, never the fake address.

Fake IP saves a DNS round trip before each new connection and keeps the real resolution on the proxy side, which resolves the domain remotely.

```shell
dns {
    upstream {
        alidns: 'udp://223.5.5.5:53'
        fakeip: 'fakeip://fakeip'
    }
    routing {
        request {
            qname(geosite:cn) -> alidns
            fallback: fakeip
        }
    }
}

routing {
    dip(geoip:private) -> direct
    domain(geosite:cn) -> direct
    dip(geoip:cn) -> direct
    fallback: my_group
}
```

## URI

```
fakeip://<any host>[:<port>][?inet4_range=<prefix>&inet6_range=<prefix>&ttl=<seconds>]
```

Host and port only name the upstream: nothing is dialed, and no `bootstrap_resolver` is needed.

| Option | Description |
| --- | --- |
| `inet4_range` | IPv4 range of fake addresses. Default `198.18.0.0/15`. The first two addresses and the last one are never handed out. |
| `inet6_range` | IPv6 range of fake addresses, for example `fc00::/18`. Optional. Without it, `AAAA` queries get an empty `NOERROR` answer and clients use the IPv4 address. |
| `ttl` | TTL of the answers, in seconds, `1` to `3600`. Default `1`. Keep it short: clients come back to dae and the mapping stays fresh. |

A range holds one domain per address: 131069 domains with the default `198.18.0.0/15`, and never more than 262144 however large the range. When every address is taken, the least recently used domain gives its address to the new one. A mapping is kept as long as it is used: each query for the domain and each new connection to its address refreshes it.

Several `fakeip://` upstreams share one pool when their ranges are identical. Ranges that overlap without being identical are refused by `dae validate` and at startup.

## Answers

| Query | Answer |
| --- | --- |
| `A` | The fake IPv4 address of the domain. |
| `AAAA` | The fake IPv6 address with `inet6_range`; otherwise an empty `NOERROR` answer. |
| `PTR` of a fake address | The mapped domain. |
| Anything else (`HTTPS`, `TXT`, `MX`, ...) | An empty `NOERROR` answer. Never `NXDOMAIN`, which would tell the client that the name does not exist at all. |

Fake answers skip `dns.routing.response`. The default range lies in `geoip:private`, so a rule such as `ip(geoip:private) -> googledns` would otherwise send every fake answer to another upstream.

dae's own lookups (node hosts, subscriptions, rule providers) never get fake addresses: when their DNS routing leads to a `fakeip://` upstream, dae resolves them with its base resolver instead.

## Routing a fake address

Connections to a fake address always go to the control plane, whatever the kernel-side rules say, and are routed there with the mapped domain:

- `domain()`, `pname()`, `sip()`, `port()`, `l4proto()`, `mac()` and the other rules work as usual.
- `dip()` never matches a fake address: the real address is unknown, so the domain rules decide. `dip(geoip:private) -> direct` therefore does not catch fake addresses, and all other `dip()` rules still work for real addresses.
- `sniffing` is not needed: the domain is known from the address.

The domain is dialed as follows:

- Through a proxy, the proxy gets the domain and resolves it remotely.
- Through `direct`, `must_direct` or a direct node in a group, dae resolves the domain to a real address first and dials that address, never the fake one. It asks `global.bootstrap_resolver` when it is set, else the host resolver. Addresses in a fake range are thrown away, so a host resolver that forwards to dae itself cannot loop. If no real address is found, the connection fails. The result is reused for 60 seconds.
- UDP to a fake address is relayed the same way; replies reach the client from the fake address it sent to.

A connection to a fake address that has no mapping, for example one a client cached before dae restarted, is routed by the sniffed domain when sniffing finds one and refused otherwise.

## Reload and restart

Mappings survive `dae reload`: they live in the dae process, not in the configuration generation. Connections made before the reload and answers clients still hold keep resolving to the right domain. If a reload changes `inet4_range` or `inet6_range` to a range that does not overlap the old one, dae keeps the old mappings too and still routes connections to them. The same holds when a reload removes the `fakeip://` upstream; an old range that never handed out an address is dropped at the reload. A new range that overlaps the old one replaces it.

Mappings do not survive a restart of dae. With the default `ttl` of one second, clients ask again almost at once.

## Notes

- Fake IP needs clients to use dae for DNS (the usual dae setup), so dae can hand out and remember the addresses.
- Give the LAN no other use of the fake ranges: traffic to them is always taken over by dae.
- Applications that pin an address they resolved elsewhere, or that use their own DoH, do not see fake addresses and are routed as before.
