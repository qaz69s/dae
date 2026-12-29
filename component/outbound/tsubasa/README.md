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
| `look=quic` | open as a browser's QUIC handshake (`look-name=` / `sni=` the site name) |
| `hello=browser` | the server takes a browser's hello (as `tsubasa-tun -link` prints) |
| `obfs=1` / `obfs=tls` / `obfs=none` | PSK-keyed obfuscation (not with `look`) |
| `paths=N` | N sockets (source ports) to the server |
| `fec=0` | forward error correction is on unless `fec=0`, as yamabiko sets it up for a pasted link (`fec-gen`, `fec-min`, `fec-target`, `harq=0`) |
| `hop=15m` | move to a fresh session after about this long (`0`: never) |
| `keepalive=15s` | keepalive interval |
| `also=IP[:PORT],...` | further ways to the server |
| `cc=1`, `mtu=1452`, `window=LO-HI`, `policy=auto`, `calibrate=0`, `pmtu=0`, `reorder=0`, `rests=0` | tuning, as tsubasa-tun's flags |
| `verbose=1` | tsubasa's own log on stderr |

`ip=` is accepted and ignored (it is the tunnel address of a VPN client), as is
any other key this outbound does not know, such as `ipv6=1`.

## Not supported

- `transport=faketcp` / `auto` and `look=tls` (fake-TCP wire)
- relay chains (`via=`), mesh
- a tsubasa node behind another proxy (`a -> tsubasa://...`): tsubasa opens its
  own UDP sockets, marked with dae's `so_mark_from_dae`; the dialer before it
  is used only to resolve the servers' names.
