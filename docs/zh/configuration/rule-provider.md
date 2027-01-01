# 规则集：`rule_provider`

dae 可以加载 [mihomo](https://wiki.metacubex.one/config/rule-providers/) 规则集（rule-providers），并像 `geosite:` / `geoip:` 一样在分流和 DNS 分流中使用。

```jsonc
rule_provider {
    cn {
        url: 'https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo/geosite/cn.mrs'
        behavior: domain        # domain | ipcidr | classical
        format: mrs             # mrs | yaml | text
        interval: 86400         # 秒数或时长（24h）；默认 86400；0 表示不定期更新
    }
    telegram {
        url: 'https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo/geoip/telegram.mrs'
        behavior: ipcidr
    }
    local_one {
        path: '/etc/dae/rules/x.yaml'   # 使用本地文件代替 url
        behavior: classical
        format: yaml
    }
}

routing {
    domain(ruleset:cn) -> direct
    dip(ruleset:telegram) -> proxy
    ruleset(local_one) -> proxy
    fallback: proxy
}

dns {
    upstream {
        alidns: 'udp://223.5.5.5:53'
        googledns: 'tcp+udp://8.8.8.8:53'
    }
    routing {
        request {
            qname(ruleset:cn) -> alidns
            fallback: googledns
        }
    }
}
```

## 选项

| 选项 | 说明 |
| --- | --- |
| `url` | 规则集的 HTTP(S) 地址。与 `path` 互斥。 |
| `path` | 本地文件。相对路径以配置文件所在目录为基准。 |
| `behavior` | 必填。`domain`、`ipcidr` 或 `classical`。 |
| `format` | `mrs`、`yaml` 或 `text`。省略时按扩展名推断：`.mrs`、`.yaml`/`.yml`，其余为 `text`。`mrs` 只支持 `domain` 与 `ipcidr`。 |
| `interval` | `url` 规则集的更新间隔：秒数（`86400`）或时长（`24h`）。默认 `86400`。`0` 关闭定期更新。取值必须为 `0` 或不少于一分钟。 |

规则集名称可包含字母、数字、`_`、`-` 和 `.`。

## 使用规则集

| 写法 | 含义 |
| --- | --- |
| `ruleset(name)` | 按 behavior 展开：`domain` 展开为 `domain(...)`，`ipcidr` 展开为 `dip(...)`，`classical` 按条目类型（domain、dip、sip、dport、sport、pname、l4proto、dscp）各展开为一条规则，顺序为各类型在规则集中首次出现的顺序。可写多个名称：`ruleset(a, b)`。 |
| `domain(ruleset:name)` | 规则集中的域名条目（`domain` 规则集，或 `classical` 规则集中的 DOMAIN* / GEOSITE 条目）。可与其它参数混用：`domain(ruleset:cn, suffix: example.com)`。 |
| `dip(ruleset:name)` / `sip(ruleset:name)` | `ipcidr` 规则集的 CIDR。对 `classical` 规则集，`dip` 取 IP-CIDR / IP-CIDR6 / GEOIP，`sip` 取 SRC-IP-CIDR。 |
| `dport`、`sport`、`pname`、`l4proto`、`dscp` 配合 `ruleset:name` | `classical` 规则集中对应类型的条目。 |
| `dns.routing.request` / `response` 中的 `qname(ruleset:name)` | 同 `domain(ruleset:name)`。`dns.routing.response` 中的 `ip(ruleset:name)` 同 `dip`。`ruleset(name)` 简写只用于 `routing` 段。 |

例如 `classical` 规则 `ruleset(x) && l4proto(tcp) -> proxy` 会展开为 `domain(...) && l4proto(tcp) -> proxy`、`dip(...) && l4proto(tcp) -> proxy` 等：每条规则保留其它函数与出站，效果与"匹配任一条目"的单条规则相同。`!ruleset(x)` 只在规则集展开为单个函数时允许；否则请分别取反 `domain(ruleset:x)`、`dip(ruleset:x)` 等。

引用未定义的规则集，或在其 behavior 不提供的函数中使用（例如对 `domain` 规则集写 `dip(ruleset:cn)`），都是配置错误。

## 条目语法

域名条目遵循 mihomo 语义：

| 条目 | 匹配 | dae 键 |
| --- | --- | --- |
| `example.com` | 仅 `example.com` | `full` |
| `+.example.com` | `example.com` 及其所有子域名 | `suffix` |
| `.example.com` | 所有子域名，**不含** `example.com` 本身 | 以点开头的 `suffix` |
| `*.example.com` | 恰好一级标签，如 `a.example.com` | `regex` |

`ipcidr` 条目为 CIDR 或单个地址。

`classical` 条目为不带目标的 mihomo 规则行。支持的类型：

| mihomo | dae |
| --- | --- |
| `DOMAIN` | `domain(full: ...)` |
| `DOMAIN-SUFFIX` | `domain(suffix: ...)` |
| `DOMAIN-KEYWORD` | `domain(keyword: ...)` |
| `DOMAIN-REGEX` | `domain(regex: ...)`（Go 正则语法） |
| `DOMAIN-WILDCARD` | `domain(regex: ...)` |
| `GEOSITE` | `domain(geosite: ...)`（需要 geosite.dat） |
| `GEOIP` | `dip(geoip: ...)`（需要 geoip.dat） |
| `IP-CIDR`、`IP-CIDR6` | `dip(...)`（忽略 `no-resolve`） |
| `SRC-IP-CIDR` | `sip(...)` |
| `DST-PORT`、`SRC-PORT` | `dport(...)`、`sport(...)`（单个端口、范围 `a-b` 或 `a/b`） |
| `PROCESS-NAME` | `pname(...)` |
| `NETWORK` | `l4proto(tcp/udp)` |
| `DSCP` | `dscp(...)` |

其它类型（`AND`、`OR`、`NOT`、`RULE-SET`、`SUB-RULE`、`MATCH`、`IP-ASN`、`SRC-IP-ASN`、`IP-SUFFIX`、`SRC-IP-SUFFIX`、`SRC-GEOIP`、`PROCESS-PATH`、`PROCESS-PATH-REGEX`、`PROCESS-NAME-REGEX`、`UID`、`IN-PORT`、`IN-TYPE`、`IN-USER`、`IN-NAME` 等）会被跳过，dae 对每个规则集输出一条警告，列出各类型被跳过的条目数。

格式：`text` 每行一条，`#` 开头为注释；`yaml` 为 `payload:` 列表；`mrs` 为 mihomo 二进制格式（zstd 压缩的简洁域名集合或 IP 区间集合）。域名 `mrs` 在加载时会被展开为 `full` / `suffix` / `regex` 条目。

## 下载、缓存与更新

- dae 启动时从不下载规则集，也从不绕过自身分流下载。`url` 规则集通过 dae 分流为该 URL 主机选出的出站下载，与 API 的 UI 和内核升级走同一路径（相当于局域网客户端访问该主机；分流结果为 `direct` 时直接下载），与 `api.upgrade_outbound` 无关。因此只要该主机被分流到代理，即使路由器无法直连该主机，也能取得规则集。
- 内容缓存在 `<配置目录>/rules/<名称>.<格式>`（配置为 `/etc/dae/config.dae` 时即 `/etc/dae/rules/`）。启动和每次重载时，`url` 规则集都从该缓存读取，不论缓存新旧。
- **首次启动且没有缓存。** 尚无缓存（或缓存无法解析）的 `url` 规则集不会阻止 dae 启动：dae 先不带该规则集运行。`routing` 与 `dns.routing` 中引用它的每条规则（任意函数中的 `ruleset:名称`，或 `ruleset(名称)`，无论是否取反）暂时整条跳过，并且每个规则集输出一条警告：`rule provider cn not downloaded yet; 3 rules referencing it skipped until it is fetched through the proxy`。即使规则只有一个条件或一个参数引用该规则集（例如 `domain(ruleset:cn, suffix: example.com)` 或 `ruleset(cn) && l4proto(tcp)`），也会整条跳过；在下载完成前，这些连接或查询会落到后面的规则和 `fallback`。某个段落只剩 `fallback` 也是合法配置。
- 控制面一运行，dae 立即下载所有缺失的规则集，不等待 `interval`。下载失败时依次在 10 秒、30 秒、1 分钟后重试，之后每 5 分钟重试一次，直到成功。下载成功后写入缓存，并通过常规重载路径（等同 `dae reload`）重载一次；几秒内相继下载完成的多个规则集合并为一次重载。重载后被跳过的规则恢复生效。
- `path` 规则集的文件缺失或无效仍是配置错误：dae 拒绝启动（重载时保留当前运行的配置）。引用未定义的规则集，或已加载的规则集在所用函数中没有可用条目，同样是配置错误。
- 每次下载限制 32 MiB、60 秒，且必须解析成功才会使用；下载失败或内容无效时不会覆盖缓存。
- dae 每分钟检查一次各规则集的缓存是否超过 `interval`，超过则同样经分流下载；内容有变化时写入缓存并重载自身。内容未变化时只刷新缓存时间。`interval: 0` 时已缓存的规则集不再更新（缺失的仍会下载一次）。
- `dae validate`（OpenWrt 启动脚本在 `dae run` 之前会执行）与通过 API 修改配置时不会下载，也不写缓存：会检查本地文件与已缓存的 url 规则集，从未下载过的 url 规则集用占位内容校验，因此首次启动时校验也能通过。
- 如需预置规则集，可在能访问源站的机器上下载后放到 `<配置目录>/rules/<名称>.<格式>`（格式为 `mrs`、`yaml` 或 `text`，取配置值或推断值）。

## 说明

- 大型域名集合（如与 `geosite:cn` 同等规模、10 万条以上）的内存与加载耗时与对应的 `geosite:` 规则相当；域名 `mrs` 文件在磁盘上远小于展开后的内存占用。
- 引用了规则集的 DNS 分流在每次重载时都会重建，此时 DNS 缓存不会跨重载保留。
