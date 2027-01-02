# tsubasa outbound for dae

A native dae outbound for [tsubasa](https://github.com/AFK-in-RL/tsubasa)
servers. TCP is carried on the session's reliable streams (`OpenStream`),
UDP on its datagram streams (`OpenUDP`), one flow per destination so that
full-cone UDP works. One tsubasa session per link is shared by every
connection of that node; it starts on the first dial and is started again if
it ended.

## License note

This directory's glue code is AGPL-3.0-only, like dae. It links
`github.com/AFK-in-RL/tsubasa`, which is licensed under
**PolyForm-Noncommercial-1.0.0**: a dae binary built with this package may be
used for noncommercial purposes only.

## Server

The server must take streams:

    TSUBASA_PASSWORD=... tsubasa-tun -mode server -streams -tun-addr 10.9.0.1/24

`tsubasa-tun -mode server ... -link HOST` prints a link this outbound accepts.

## Link

    tsubasa://<url-encoded password>@host:port[,host2:port2]?<options>#name

Servers after the first are failover. Options (all optional):

| key | meaning |
| --- | --- |
| `transport=faketcp` | the wire under TCP headers, for paths that discard UDP (raw sockets: dae as root / `CAP_NET_RAW`; the server runs `-transport faketcp` or `auto`) |
| `transport=faketcp-auto` (or `auto`) | UDP, and fake-TCP on a path where that delivers more (the server runs `-transport auto`) |
| `look=quic` | open as a browser's QUIC handshake (`look-name=` / `sni=` the site name); with `transport=udp` or `faketcp-auto` |
| `look=tls` | open as a browser's TLS handshake; with `transport=faketcp` only |
| `via=CHAIN-PASSWORD` | a relay chain that carries the session (as `tsubasa-tun -via`): the link's servers are the chain's first relay, `via` its password, and the link's password the server's at the chain's end (its `-carry-listen`). `transport`, `obfs`, `look`, `paths`, `fec` and the rest are for the hop to the first relay |
| `hello=browser` | the server takes a browser's hello (as `tsubasa-tun -link` prints) |
| `obfs=1` / `obfs=tls` / `obfs=none` | PSK-keyed obfuscation (not with `look`) |
| `paths=N` | N sockets (source ports) to the server |
| `fec=0` | forward error correction is on unless `fec=0`, as yamabiko sets it up for a pasted link (`fec-gen`, `fec-min`, `fec-target`, `harq=0`) |
| `hop=15m` | move to a fresh session after about this long (`0`: never) |
| `keepalive=15s` | keepalive interval |
| `also=IP[:PORT],...` | further ways to the server (over UDP: not with `transport=faketcp` nor `via`) |
| `cc=1`, `mtu=1452`, `window=LO-HI`, `policy=auto`, `calibrate=0`, `pmtu=0`, `reorder=0`, `rests=0` | tuning, as tsubasa-tun's flags |
| `verbose=1` | tsubasa's own log on stderr |

`ip=` is accepted and ignored (it is the tunnel address of a VPN client), as is
any other key this outbound does not know, such as `ipv6=1`.

## Sockets and dae's mark

The UDP sockets of a session, and of the hop to a chain's first relay, carry
dae's `so_mark_from_dae` (`SetSocketMark`), so dae lets the wire out instead of
capturing it again.

The fake-TCP wire (`transport=faketcp`, and `faketcp-auto` once it has moved a
path under TCP headers) goes out through raw sockets that tsubasa v1.314.72
opens itself, with no hook for a socket option: those sockets do **not** carry
`so_mark_from_dae`. dae's eBPF still recognises their packets as its own, by
process (the socket is created by dae's process, and the handshake's SYN is
matched to dae's pid; the rest of the flow has no proxied state and passes), so
they are not looped through the node. What the mark alone does does not apply to
them: an `ip rule fwmark ...` policy route for dae's own traffic does not steer
the fake-TCP wire, which goes by the main routing table (and its source address
is picked by it).

## Not supported

- mesh
- a tsubasa node behind another proxy (`a -> tsubasa://...`): tsubasa opens its
  own sockets, UDP ones marked with dae's `so_mark_from_dae`; the dialer before
  it is used only to resolve the servers' names (of the first relay, with `via`).
- `ports=` (the server's own UDP ports) is accepted and ignored.
