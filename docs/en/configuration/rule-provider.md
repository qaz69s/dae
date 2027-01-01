# Rule providers: `rule_provider`

dae can load [mihomo](https://wiki.metacubex.one/en/config/rule-providers/) rule-sets (rule-providers) and use them in routing and DNS routing, next to `geosite:` / `geoip:`.

```jsonc
rule_provider {
    cn {
        url: 'https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo/geosite/cn.mrs'
        behavior: domain        # domain | ipcidr | classical
        format: mrs             # mrs | yaml | text
        interval: 86400         # seconds or a duration (24h); default 86400; 0 = no periodic refresh
    }
    telegram {
        url: 'https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo/geoip/telegram.mrs'
        behavior: ipcidr
    }
    local_one {
        path: '/etc/dae/rules/x.yaml'   # a local file instead of a url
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

## Options

| Option | Description |
| --- | --- |
| `url` | HTTP(S) URL of the rule-set. Mutually exclusive with `path`. |
| `path` | Local file. A relative path is resolved against the directory of the configuration file. |
| `behavior` | Required. `domain`, `ipcidr` or `classical`. |
| `format` | `mrs`, `yaml` or `text`. When omitted it is inferred from the extension: `.mrs`, `.yaml`/`.yml`, anything else is `text`. `mrs` supports only `domain` and `ipcidr`. |
| `interval` | Refresh interval of a `url` provider: plain seconds (`86400`) or a duration (`24h`). Default `86400`. `0` disables the periodic refresh. It must be `0` or at least one minute. |

The name of a provider may contain letters, digits, `_`, `-` and `.`.

## Using a provider

| Form | Meaning |
| --- | --- |
| `ruleset(name)` | Expanded by behavior: `domain` becomes `domain(...)`, `ipcidr` becomes `dip(...)`, and `classical` becomes one rule per entry type (domain, dip, sip, dport, sport, pname, l4proto, dscp), in the order the types first appear in the provider. Several names can be given: `ruleset(a, b)`. |
| `domain(ruleset:name)` | The domain entries of the provider (a `domain` provider, or the DOMAIN* / GEOSITE entries of a `classical` one). Can be mixed with other params: `domain(ruleset:cn, suffix: example.com)`. |
| `dip(ruleset:name)` / `sip(ruleset:name)` | The CIDRs of an `ipcidr` provider. For a `classical` provider `dip` takes IP-CIDR / IP-CIDR6 / GEOIP and `sip` takes SRC-IP-CIDR. |
| `dport`, `sport`, `pname`, `l4proto`, `dscp` with `ruleset:name` | The matching entries of a `classical` provider. |
| `qname(ruleset:name)` in `dns.routing.request` / `response` | Like `domain(ruleset:name)`. `ip(ruleset:name)` in `dns.routing.response` works like `dip`. The `ruleset(name)` shorthand is for the `routing` section only. |

A `classical` rule line `ruleset(x) && l4proto(tcp) -> proxy` becomes, for example, `domain(...) && l4proto(tcp) -> proxy`, `dip(...) && l4proto(tcp) -> proxy`: every rule keeps the other functions and the outbound, so the result is the same as one rule matching any entry. `!ruleset(x)` is only allowed when the provider expands to a single function; otherwise negate `domain(ruleset:x)`, `dip(ruleset:x)`, ... separately.

Referencing a provider that is not defined, or using it in a function its behavior does not provide (for example `dip(ruleset:cn)` with a `domain` provider), is a configuration error.

## Entry syntax

Domain entries follow mihomo:

| Entry | Matches | dae key |
| --- | --- | --- |
| `example.com` | exactly `example.com` | `full` |
| `+.example.com` | `example.com` and all subdomains | `suffix` |
| `.example.com` | all subdomains, **not** `example.com` itself | `suffix` with a leading dot |
| `*.example.com` | exactly one label, e.g. `a.example.com` | `regex` |

`ipcidr` entries are CIDRs or single addresses.

`classical` entries are mihomo rule lines without a target. Supported types:

| mihomo | dae |
| --- | --- |
| `DOMAIN` | `domain(full: ...)` |
| `DOMAIN-SUFFIX` | `domain(suffix: ...)` |
| `DOMAIN-KEYWORD` | `domain(keyword: ...)` |
| `DOMAIN-REGEX` | `domain(regex: ...)` (Go regular expression syntax) |
| `DOMAIN-WILDCARD` | `domain(regex: ...)` |
| `GEOSITE` | `domain(geosite: ...)` (needs geosite.dat) |
| `GEOIP` | `dip(geoip: ...)` (needs geoip.dat) |
| `IP-CIDR`, `IP-CIDR6` | `dip(...)` (`no-resolve` is ignored) |
| `SRC-IP-CIDR` | `sip(...)` |
| `DST-PORT`, `SRC-PORT` | `dport(...)`, `sport(...)` (single port, range `a-b`, or `a/b`) |
| `PROCESS-NAME` | `pname(...)` |
| `NETWORK` | `l4proto(tcp/udp)` |
| `DSCP` | `dscp(...)` |

Other types (`AND`, `OR`, `NOT`, `RULE-SET`, `SUB-RULE`, `MATCH`, `IP-ASN`, `SRC-IP-ASN`, `IP-SUFFIX`, `SRC-IP-SUFFIX`, `SRC-GEOIP`, `PROCESS-PATH`, `PROCESS-PATH-REGEX`, `PROCESS-NAME-REGEX`, `UID`, `IN-PORT`, `IN-TYPE`, `IN-USER`, `IN-NAME`, ...) are skipped. dae logs one warning per provider with the number of skipped entries by type.

Formats: `text` is one entry per line with `#` comments; `yaml` is a `payload:` list; `mrs` is mihomo's binary format (zstd-compressed succinct domain set or IP range set). A domain `mrs` set is enumerated into `full` / `suffix` / `regex` entries when it is loaded.

## Download, cache and refresh

- dae never downloads a rule-set while it starts, and never outside its own routing. A `url` provider is downloaded through the outbound dae's routing picks for the URL's host, the same path the API's UI and core upgrades take (as if a LAN client connected to that host; a `direct` verdict downloads directly). `api.upgrade_outbound` is not involved. So when the host is routed to a proxy, a router that cannot reach it directly still gets the rule-set.
- The payload is cached in `<config dir>/rules/<name>.<format>` (for `/etc/dae/config.dae`, `/etc/dae/rules/`). At start and on every reload, a `url` provider is read from this cache, whatever its age.
- **First start without a cache.** A `url` provider that has no cache yet (or an unreadable one) does not stop dae: it starts without that provider. Every `routing` and `dns.routing` rule that references it (`ruleset:name` in any function, or `ruleset(name)`, negated or not) is left out entirely for now, and dae logs one warning per provider: `rule provider cn not downloaded yet; 3 rules referencing it skipped until it is fetched through the proxy`. The whole rule is dropped even when only one of its conditions or params references the provider (for example `domain(ruleset:cn, suffix: example.com)` or `ruleset(cn) && l4proto(tcp)`), so until the download those connections or queries fall through to the later rules and the `fallback`. A section left with only its `fallback` is valid.
- As soon as the control plane runs, dae downloads every missing provider at once, without waiting for `interval`. A failed download is retried after 10 s, 30 s, 1 min, then every 5 min until it succeeds. When downloads succeed, dae writes the cache and reloads itself once through the normal reload path (the same as `dae reload`); providers downloaded within a few seconds of each other share one reload. The reload brings the skipped rules back.
- A `path` provider whose file is missing or invalid is still a configuration error: dae refuses to start (or keeps the running generation on reload). So is referencing an undefined provider, or a loaded provider that has no entries for the function it is used in.
- Each download is limited to 32 MiB and 60 seconds, and must parse before it is used; a failed or invalid download never replaces the cache.
- dae checks every minute whether a provider's cache is older than its `interval`, downloads it through the same routing, and when the content changed it writes the cache and reloads itself. Unchanged content only renews the cache time. With `interval: 0` a cached provider is never refreshed (a missing one is still downloaded once).
- `dae validate` (run by the OpenWrt init script before `dae run`) and configuration edits through the API never download and write no cache: path providers and cached url providers are checked, and a url provider that was never downloaded is validated against a placeholder, so validation passes on a first start.
- To preload rule-sets on a machine that can reach the source, put the files at `<config dir>/rules/<name>.<format>` (the format is `mrs`, `yaml` or `text`, as configured or inferred).

## Notes

- Large domain sets (for example `geosite:cn`-sized sets with 100k+ entries) cost memory and load time like the equivalent `geosite:` rule; a domain `mrs` file is much smaller on disk than in memory once enumerated.
- DNS routing that references a rule provider is rebuilt on every reload, so the DNS cache is not carried across reloads in that case.
