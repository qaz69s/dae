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

## Per filter line: `[dialer_proxy: <group>]`

`dialer_proxy` can also be set on one `filter` line as an annotation. Only the nodes that line selects are chained; the other lines of the same group stay direct. This makes **mixed groups**: one group whose members are partly chained and partly direct, selected by one policy.

```jsonc
subscription {
    airport: 'https://airport.example/sub'      # transit nodes
    sub_b:   'https://vps-b.example/sub'        # landing nodes that need a transit
    sub_c:   'https://vps-c.example/sub'        # nodes that are fine directly
}

group {
    a {
        filter: subtag(airport)
        policy: min_moving_avg
    }
    proxy {
        # sub_b's nodes go  dae -> a's node -> sub_b's node -> target
        filter: subtag(sub_b) [dialer_proxy: a]
        # sub_c's nodes dial directly
        filter: subtag(sub_c)
        policy: min_moving_avg
    }
}
```

The annotation combines with `add_latency`:

```jsonc
        filter: subtag(sub_b) [dialer_proxy: a, add_latency: -50ms]
```

Chaining **by subscription**, each subscription behind its own transit group:

```jsonc
group {
    hk { filter: subtag(airport) && name(keyword: 'HK')  policy: min_moving_avg }
    jp { filter: subtag(airport) && name(keyword: 'JP')  policy: min_moving_avg }
    landing {
        filter: subtag(home_hk) [dialer_proxy: hk]     # home_hk behind HK transit
        filter: subtag(home_jp) [dialer_proxy: jp]     # home_jp behind JP transit
        filter: subtag(vps_direct)                     # direct
        policy: min_moving_avg
    }
}
```

Rules:

- **Group option vs annotation.** A group-level `dialer_proxy: x` is the same as writing `[dialer_proxy: x]` on every filter line of the group (and applies to all nodes when the group has no filter). When a line has its own annotation, **the annotation wins** for the nodes that line selects. There is no annotation that turns the group option off for one line (`direct` is rejected); put such nodes in a group without `dialer_proxy`.
- **A node selected by several lines.** Without `dialer_proxy`, a node is a member once and the first line that selects it decides its annotation (the historical behavior). With `dialer_proxy`, this holds per transit: a node is a member **once per distinct transit** (direct counts as one). So `filter: name(keyword: 'b1')` plus `filter: subtag(sub_b) [dialer_proxy: a]` make node `b1` two members, one direct and one through `a`.
- **Separate instances.** Each of those members is its own dialer instance with its own health checks, latency and statistics, also separate from the same node in other groups or behind other transits, and reload inherits health per instance.
- **API.** A chained member has `x-dae: {dialer_proxy, node_id}` in the group's `members`. When a group holds a node more than once, the first instance keeps the node ID as member ID and each later one gets a derived member ID, so every member stays selectable. `config["x-dae"].filter_dialer_proxy` lists the transit groups the group's annotations name; `config["x-dae"].dialer_proxy` is still the group option.
- **Validation** covers annotations too: an annotation naming a missing group, `direct` / `block`, or the line's own group is rejected, and cycles are checked over group options and annotations together, e.g. `a { filter: subtag(x) [dialer_proxy: b] }` with `b { dialer_proxy: a }` is `dialer_proxy forms a cycle: a -> b -> a`. A group option counts as an edge even when every line of the group overrides it.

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

`dialer_proxy` (group option or filter annotation) must name another group of the same config. These are rejected when the config is loaded:

- a group that does not exist, or `direct` / `block`;
- the group itself;
- a cycle, reported as `dialer_proxy forms a cycle: a -> b -> a`, counting group options and filter annotations together.

An annotation error names its line, e.g. `group "b": filter annotation dialer_proxy (on "filter: subtag(x)") refers to group "nope", which does not exist`.

## Limitations

- **tsubasa nodes cannot be landing nodes.** tsubasa opens its own sockets instead of dialing through the dialer below it, so it would bypass the transit. Such a node (also inside an `a -> b` link chain) is left out of a landing group with a warning in the log. tsubasa nodes can be used in transit groups.
- Protocols that keep one long-lived multiplexed session per node (tidal, hysteria2, tuic, juicity, anytls, ...) open that session through the transit node selected when the session is set up. Connections inside it stay on that transit node until the session is re-established.
