# 链式代理：`dialer_proxy`

策略组可以通过组选项 `dialer_proxy` 串在另一个策略组后面。设置该选项的组是**落地组**，它指向的组是**中转组**。落地组中的每个节点，都经由中转组**当前选中的节点**去连接自己的服务器：

```text
dae -> 中转组选中的节点 -> 落地节点 -> 目标
```

```jsonc
group {
    # 中转组：机场节点，自动选最快
    transit {
        filter: subtag(airport)
        policy: min_moving_avg
    }
    # 落地组：家宽 / 自建 VPS，全部经由 transit 组出站
    landing {
        filter: subtag(home_vps)
        policy: min_moving_avg
        dialer_proxy: transit
    }
}

routing {
    domain(geosite:openai) -> landing
    fallback: transit
}
```

## 按 filter 行：`[dialer_proxy: <组名>]`

`dialer_proxy` 也可以作为注解写在某一行 `filter` 上，只让**这一行选中的节点**走中转，同组其他行照常直连。这样就得到**混合组**：一个组里一部分成员走链式、一部分直连，由同一个策略选择。

```jsonc
subscription {
    airport: 'https://airport.example/sub'      # 中转节点
    sub_b:   'https://vps-b.example/sub'        # 需要中转的落地节点
    sub_c:   'https://vps-c.example/sub'        # 直连即可的节点
}

group {
    a {
        filter: subtag(airport)
        policy: min_moving_avg
    }
    proxy {
        # sub_b 的节点：dae -> a 组选中的节点 -> sub_b 的节点 -> 目标
        filter: subtag(sub_b) [dialer_proxy: a]
        # sub_c 的节点直连
        filter: subtag(sub_c)
        policy: min_moving_avg
    }
}
```

可与 `add_latency` 写在同一个注解里：

```jsonc
        filter: subtag(sub_b) [dialer_proxy: a, add_latency: -50ms]
```

**按订阅**分别指定中转组：

```jsonc
group {
    hk { filter: subtag(airport) && name(keyword: 'HK')  policy: min_moving_avg }
    jp { filter: subtag(airport) && name(keyword: 'JP')  policy: min_moving_avg }
    landing {
        filter: subtag(home_hk) [dialer_proxy: hk]     # home_hk 经香港中转
        filter: subtag(home_jp) [dialer_proxy: jp]     # home_jp 经日本中转
        filter: subtag(vps_direct)                     # 直连
        policy: min_moving_avg
    }
}
```

规则：

- **组级与注解**：组级 `dialer_proxy: x` 等价于给该组每一行 filter 都加上 `[dialer_proxy: x]`（组没有 filter 时作用于全部节点）。某一行自己有注解时，这一行选中的节点**以注解为准**。没有「对某一行取消组级中转」的写法（`direct` 会被拒绝），需要直连的节点请放到不带 `dialer_proxy` 的组里。
- **一个节点被多行选中**：不使用 `dialer_proxy` 时，节点只作为一个成员，由第一个选中它的行决定注解（原有行为）。使用 `dialer_proxy` 时按中转分别计算：节点对**每个不同的中转**各成为一个成员（直连也算一种）。例如 `filter: name(keyword: 'b1')` 加 `filter: subtag(sub_b) [dialer_proxy: a]`，节点 `b1` 就是两个成员，一个直连、一个经 `a`。
- **独立实例**：上述每个成员都是独立的拨号器实例，健康检查、延迟、统计各自独立，也与其他组里、其他中转后面的同一节点互不相干；重载时按实例继承健康状态。
- **API**：组的 `members` 中链式成员带 `x-dae: {dialer_proxy, node_id}`。同一组里同一节点出现多次时，第一个实例沿用节点 ID 作为成员 ID，后面的实例使用派生的成员 ID，保证每个成员都能被选中。`config["x-dae"].filter_dialer_proxy` 列出该组注解引用的中转组；`config["x-dae"].dialer_proxy` 仍是组级选项。
- **校验**同样覆盖注解：注解指向不存在的组、`direct` / `block` 或所在组自身都会报错；成环检查把组级和注解的引用放在一起算，例如 `a { filter: subtag(x) [dialer_proxy: b] }` 加 `b { dialer_proxy: a }` 会报 `dialer_proxy forms a cycle: a -> b -> a`。即使组内每一行都用注解覆盖了组级选项，组级引用仍计入成环检查。

## 行为

- **动态中转**：每次拨号（包括健康检查）都按中转组自己的策略、存活集合和运行时选择（包括通过 API 切换的 `select` 组）选出中转节点。中转组切换节点后，落地组从下一个连接起立即跟随。
- **独立实例**：同一个节点同时出现在普通组和落地组里时，会得到两个拨号器实例（一个直连，一个链式），健康检查、延迟和统计互不混用；重载时继承健康状态也会区分两者。
- **健康检查走整条链**：落地节点显示的延迟是整条链路（中转 + 落地）的延迟。
- **不回落直连**：中转组没有可用节点时，拨号直接报错，落地节点绝不会直连自己的服务器。
- **UDP**：经链路转发 UDP 需要中转节点的协议支持 UDP（shadowsocks、trojan、vmess/vless、socks5、hysteria2、tuic、juicity、tidal、tsubasa 等）。中转节点不支持 UDP 时（例如 http 代理），UDP 拨号会报错 `dialer_proxy: transit node does not carry UDP`，不会走直连。
- **域名解析**：落地节点的服务器域名原样交给中转节点，由中转节点在远端解析；dae-DNS 的节点解析和 sticky-IP 缓存不作用于链式节点。
- **socket mark**：真正发到网络上的只有中转节点自己的 socket，它和其他节点一样带有 dae 的 `so_mark_from_dae`，因此链式流量不会回环进 dae。
- **多级链**（`c -> b -> a`）可用；组不能指向自己，形成环（`a -> b -> a`）会在加载配置时被拒绝。

## 校验

`dialer_proxy`（组级选项或 filter 注解）必须指向同一配置中的另一个组。以下情况会在加载配置时报错：

- 指向不存在的组，或者 `direct` / `block`；
- 指向自己；
- 形成环（组级与注解的引用一起计算），报错形如 `dialer_proxy forms a cycle: a -> b -> a`。

注解的报错会带上所在的行，例如 `group "b": filter annotation dialer_proxy (on "filter: subtag(x)") refers to group "nope", which does not exist`。

## 限制

- **tsubasa 节点不能作为落地节点**：tsubasa 自己打开 socket，不经过下层拨号器，会绕过中转。这样的节点（包括出现在 `a -> b` 链接链中的情况）会被移出落地组，并在日志中给出警告。tsubasa 节点可以放在中转组里。
- 每个节点维持一条长连接多路复用会话的协议（tidal、hysteria2、tuic、juicity、anytls 等），会话建立时经由当时选中的中转节点；会话内的连接在会话重建前一直走该中转节点。
