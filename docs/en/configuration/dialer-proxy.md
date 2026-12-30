# Chained proxy: `dialer_proxy`

A group can be chained behind another group with the group option `dialer_proxy`. The group that sets it is the **landing** group; the group it names is the **transit** group. Every node of the landing group connects to its own server through the node the transit group currently selects:

```text
dae -> transit group's selected node -> landing node -> destination
```

```jsonc
group {
    transit {
        filter: subtag(airport)
        policy: min_moving_avg
    }
    landing {
        filter: subtag(home_vps)
        policy: min_moving_avg
        # Dial every node of this group through group "transit".
        dialer_proxy: transit
    }
}

routing {
    domain(geosite:openai) -> landing
    fallback: transit
}
```

## Behavior

- **Dynamic transit.** The transit node is chosen for each dial (traffic and health checks) by the transit group's own policy, alive set and runtime selection (`select` groups switched through the API included). When the transit group switches nodes, the landing group follows from the next connection.
- **Separate instances.** A node that is in an ordinary group and in a landing group gets two dialer instances, one direct and one chained, so their health checks, latencies and statistics never mix. Reload health inheritance also keeps them apart.
- **Health checks go through the chain.** The latency reported for a landing node is the latency of the whole chain (transit + landing).
- **No direct fallback.** If the transit group has no usable node, the dial fails with an error. A landing node never connects to its server directly.
- **UDP.** UDP through the chain needs a transit node whose protocol carries UDP (shadowsocks, trojan, vmess/vless, socks5, hysteria2, tuic, juicity, tidal, tsubasa, ...). With a transit node that cannot (http proxies, for example), the UDP dial fails with `dialer_proxy: transit node does not carry UDP`; it does not go direct.
- **Name resolution.** A landing node's server name is passed to the transit node, which resolves it on its side. dae-DNS node resolution and sticky-IP caching do not apply to chained nodes.
- **Socket marks.** Only the transit node's own socket reaches the network, and it carries dae's `so_mark_from_dae` exactly like any other node's socket, so chained traffic cannot loop back into dae.
- **Multi-level chains** (`c -> b -> a`) work; a group cannot refer to itself, and a cycle (`a -> b -> a`) is rejected when the config is loaded.

## Validation

`dialer_proxy` must name another group of the same config. These are rejected when the config is loaded:

- a group that does not exist, or `direct` / `block`;
- the group itself;
- a cycle, reported as `dialer_proxy forms a cycle: a -> b -> a`.

## Limitations

- **tsubasa nodes cannot be landing nodes.** tsubasa opens its own sockets instead of dialing through the dialer below it, so it would bypass the transit. Such a node (also inside an `a -> b` link chain) is left out of a landing group with a warning in the log. tsubasa nodes can be used in transit groups.
- Protocols that keep one long-lived multiplexed session per node (tidal, hysteria2, tuic, juicity, anytls, ...) open that session through the transit node selected when the session is set up. Connections inside it stay on that transit node until the session is re-established.
