# Tidal outbound for dae

A native dae outbound for [Tidal](https://github.com/qaz69s/Tidal) servers:
QUIC with BBR and packet-level FEC (lost QUIC packets are rebuilt instead of
retransmitted), falling back to TCP/TLS where UDP is blocked. One Tidal
connection per node (and socket mark) carries every TCP stream and UDP
association of that node. Sockets to the server are opened through dae's
next dialer, so `so_mark_from_dae` and chains apply.

## Link

    tidal://<url-encoded password>@host:port?sni=NAME&pin=SHA256#name

| key | meaning |
| --- | --- |
| `sni=` | TLS server name (a self-signed server's name) |
| `pin=` | SHA-256 of the server certificate, for self-signed servers |
| `insecure=1` | skip certificate checks (testing) |
| `mode=auto` / `quic` / `tcp` | transport; `auto` tries QUIC and falls back to TCP |
| `cc=bbr` / `cubic` / `brutal:MBPS` | congestion control for uploads (the server sets downloads) |
| `pktfec=0` | turn packet-level FEC off (on by default) |

The server's one-click script prints this link:

    bash <(curl -fsSL https://raw.githubusercontent.com/qaz69s/bash/tidal/tidal.sh)
