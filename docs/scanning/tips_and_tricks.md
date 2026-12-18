# Tips and Tricks

Below are some helpful tricks to help you in your adventures.

## Change Verbosity During Scan
Press enter during a BBOT scan to change the log level. This will allow you to see debugging messages, etc.

<img src="https://user-images.githubusercontent.com/20261699/224358855-9411cdc6-68a9-4cc4-828f-e30e4766101a.gif" style="max-width: 45em !important"/>

## Kill Individual Module During Scan
Sometimes a certain module can get stuck or slow down the scan. If this happens and you want to kill it, just type "`kill <module>`" in the terminal and press enter. This will kill and disable the module for the rest of the scan.

You can also kill multiple modules at a time by specifying them in a space or comma-separated list:

```bash
kill http sslcert
```

<img src="https://github.com/blacklanternsecurity/bbot/assets/20261699/61ad7123-8879-4c86-afdd-e96d7264b67c" style="max-width: 45em !important"/>

## Common Config Changes

### Speed Up Slow Modules

BBOT modules can be parallelized so that more than one instance runs at a time. By default, many modules are already set to reasonable defaults:

```python
class baddns(BaseModule):
    module_threads = 8
```

To override this, you can set a module's `module_threads` in the config:

```bash
# increase baddns threads to 20
bbot -t evilcorp.com -m baddns -c modules.baddns.module_threads=20
```

### Boost DNS Brute-force Speed

If you have a fast internet connection or are running BBOT from a cloud VM, you can speed up subdomain enumeration by raising how many brute-force queries stay in flight. The default is `1000`, which is roughly 1MB/s of DNS traffic:

```bash
# about 5MB/s
bbot -t evilcorp.com -f subdomain-enum -c dns.brute_threads=5000
```

Brute-forcing backs off on its own when resolvers start dropping queries, so raising this sets how fast BBOT will go when the resolvers can keep up, not how hard it will push regardless. If you need a firm ceiling as well, set `dns.brute_rate_limit` (queries per second, `0` for unlimited).

To be gentler on individual resolvers rather than faster, lower `dns.brute_inflight_per_resolver` (default `2`). No resolver ever receives more than this at once, however large the resolver list.

### Speed Up Scans with More DNS Resolvers

One of the most effective ways to speed up a BBOT scan is to **add more resolvers to `/etc/resolv.conf`**. BBOT's DNS resolver (blastdns) keeps up to `dns.threads` queries in flight per resolver (default `50`), up to `dns.max_concurrency` in total (default `256`), so more resolvers = more parallelism = faster scans, until that total is reached.

For OSINT, it's critical that every resolver is **unfiltered**. Specialized resolvers that try to block ads, malicious domains, etc. will intentionally omit results. Below is a sample `/etc/resolv.conf` with 11 unfiltered public resolvers:

```conf
--8<-- "docs/data/resolv-sample.conf"
```

Copy this to `/etc/resolv.conf` (or append the `nameserver` lines to your existing config). At the default 50 queries per resolver, five or six resolvers already reach the 256 total, so if you add more, raise `dns.max_concurrency` to match.

!!! tip
    If your system uses `systemd-resolved` or `resolvconf`, you may need to configure the upstream forwarders there instead of editing `/etc/resolv.conf` directly.

You can also skip `/etc/resolv.conf` and give BBOT its resolvers directly. `--custom-nameservers` (or `dns.nameservers` in your config) replaces the system resolvers for that scan:

```bash
bbot -t evilcorp.com -f subdomain-enum --custom-nameservers 8.8.8.8 1.1.1.1 9.9.9.10 64.6.64.6 74.82.42.42
```

### Web Spider

The web spider is great for finding juicy data like subdomains, email addresses, and javascript secrets buried in webpages. However since it can lengthen the duration of a scan, it's disabled by default. To enable it, use one of the built-in spider presets:

- **`spider`** -- follows links up to distance 2, depth 4, 25 links per page. Includes a blacklist to avoid following logout links.
- **`spider-heavy`** -- more aggressive: distance 4, depth 6, 50 links per page.

```bash
# spider www.evilcorp.com
bbot -t www.evilcorp.com -p spider

# pair with subdomain enumeration
bbot -t evilcorp.com -p subdomain-enum spider

# use the heavier spider
bbot -t evilcorp.com -p subdomain-enum spider-heavy
```

If you need custom settings, the spider is controlled with three config values:

- `web.spider_distance` (`0` == disabled, default: `0`): the maximum number of links that can be followed in a row.
- `web.spider_depth` (default: `1`): the maximum directory depth allowed.
- `web.spider_links_per_page` (default: `25`): the maximum number of links per page that can be followed.

```bash
# custom spider settings on the command line
bbot -t www.evilcorp.com -m http -c web.spider_distance=3 web.spider_depth=5
```

### CDN/WAF Port Filtering

CDNs and WAFs like Cloudflare answer on many ports (e.g. 2052-2096, 8080, 8443) for every host behind them. Port sources like `shodan_idb` and `portscan` report these as open, but they rarely lead anywhere useful, and probing them wastes a lot of time. By default, BBOT drops open ports and URLs on hosts tagged `cdn` or `waf` unless the port is 80 or 443.

Ports you explicitly target are never filtered. For example, `-t www.evilcorp.com:8443` keeps that port and anything discovered on it, even if the host is behind a CDN.

The same filter covers catch-all hosts, which accept a connection on any port, like some cloud load balancers and tarpits. Passive port sources can list hundreds or thousands of open ports for these, so when `shodan_idb`, `shodan_enterprise` or `censys_ip` lists more than `cdn_port_filter.max_ports` (100 by default) open TCP ports for a host, only the allowed ports and any ports you explicitly targeted are kept. The cap doesn't apply to `portscan`. Set `max_ports` to `0` to turn off just this check.

To turn the filter off and keep every port:

```bash
bbot -t evilcorp.com --allow-cdn-ports
```

You can also customize which tags count as a CDN/WAF, and which ports are allowed on them:

```bash
bbot -t evilcorp.com -c cdn_port_filter.tags=[cdn,waf,cloud] cdn_port_filter.allowed_ports=[80,443,8443]
```

Example preset:

```yaml title="cdn_ports.yml"
config:
  cdn_port_filter:
    # set to false to keep every port (same as --allow-cdn-ports)
    enabled: true
    # hosts with any of these tags are considered CDN/WAF hosts
    tags:
      - cdn
      - waf
    # ports that are still allowed on CDN/WAF hosts
    allowed_ports:
      - 80
      - 443
      - 8443
    # hosts that passive port sources list with more open ports than this keep only allowed_ports (0 = off)
    max_ports: 100
```

```bash
bbot -t evilcorp.com -p cdn_ports.yml
```

### Hosts That Resolve to Loopback

Some domains have DNS records pointing to loopback, e.g. `localhost.evilcorp.com` resolving to `127.0.0.1`. Scanning such a host means scanning the machine BBOT runs on, so by default active modules skip any host that resolves to a loopback address (`127.0.0.0/8`, `::1`, `0.0.0.0`). Passive modules still see it, and it stays in the scan's output, tagged `loopback`.

Each in-scope name like this is also reported as an `INFO` finding. A filter that trusts the target's domain, for example one meant to stop SSRF, would let the name through to the server's own loopback.

Loopback addresses you explicitly target are always scanned, along with any hosts that resolve to them. For example, `-t evilcorp.com 127.0.0.1` scans `localhost.evilcorp.com`. `localhost` itself is a name that resolves to loopback, so to scan a service on your own machine, target its address (`-t 127.0.0.1:8080`) or pass `--allow-loopback`.

To scan every host that resolves to loopback:

```bash
bbot -t evilcorp.com --allow-loopback
```

To skip these hosts without reporting them:

```bash
bbot -t evilcorp.com -c modules.dnsresolve.loopback_finding=false
```

### Custom HTTP Proxy

Web pentesters may appreciate BBOT's ability to quickly populate Burp Suite site maps for all subdomains in a target. If your scan takes web screenshots (which loads each page in a real browser), this will capture the traffic as if you manually visited each website yourself -- including auxiliary web resources and javascript API calls. To accomplish this, set the `web.http_proxy` config option like so:

```bash
# enumerate subdomains, take web screenshots, proxy through Burp
bbot -t evilcorp.com -p subdomain-enum web-screenshots -c web.http_proxy=http://127.0.0.1:8080
```

### Display `HTTP_RESPONSE` Events

BBOT's `http` module emits `HTTP_RESPONSE` events, but by default they're hidden from output. These events contain the full raw HTTP body along with headers, etc. If you want to see them, you can modify `omit_event_types` in the config:

```yaml title="~/.config/bbot/bbot.yml"
omit_event_types:
  - URL_UNVERIFIED
  # - HTTP_RESPONSE
```

### Display Out-of-scope Events
By default, BBOT only shows in-scope events (with a few exceptions for things like storage buckets). If you want to see events that BBOT is emitting internally (such as for DNS resolution, etc.), you can increase `scope.report_distance` in the config or on the command line like so:
~~~bash
# display events up to scope distance 2 (default == 0)
bbot -f subdomain-enum -t evilcorp.com -c scope.report_distance=2
~~~

### Speed Up Scans with `--fast-mode`

If you have a ready list of hosts/urls and just want to scan them as fast as possible without any extra discovery, use `--fast-mode`. It's a CLI alias for `--preset fast`, which disables non-essential speculation and DNS resolution:

```yaml
--8<-- "bbot/presets/fast.yml"
```

If you already have a list of discovered targets (e.g. URLs) and don't need DNS-based scope checks, you can go further by completely disabling DNS resolution:

~~~bash
# completely disable DNS resolution
bbot -m http -p web-screenshots -t urls.txt -c dns.disable=true
~~~

Note that the above setting _completely_ disables DNS, meaning even `A` and `AAAA` records are not resolved. This can cause problems if you're using an IP-based target or blacklist. In this case, you'll want to use `dns.minimal` instead:

~~~bash
# only resolve A and AAAA records
bbot -m http -p web-screenshots -t urls.txt -c dns.minimal=true
~~~

## FAQ

### What is `URL_UNVERIFIED`?

`URL_UNVERIFIED` events are URLs that haven't yet been visited by `http`. Once `http` visits them, it reraises them as `URL`s, tagged with their resulting status code.

For example, when [`excavate`](index.md/#types-of-modules) gets an `HTTP_RESPONSE` event, it extracts links from the raw HTTP response as `URL_UNVERIFIED`s and then passes them back to `http` to be visited.

By default, `URL_UNVERIFIED`s are hidden from output. If you want to see all of them including the out-of-scope ones, you can do it by changing `omit_event_types` and `scope.report_distance` in the config like so:

```bash
# visit www.evilcorp.com and extract all the links
bbot -t www.evilcorp.com -m http -c omit_event_types=[] scope.report_distance=2
```

### Can I crank up the threads for a module to make it go faster?

Yes, you can customize the threads for any module by setting `module_threads` like so:

```bash
bbot -t evilcorp.com -m sslcert -c modules.sslcert.module_threads=50
```

`module_threads` is one of several [universal module options](./configuration.md) that can be applied to any module.

[Next Up: Advanced Usage -->](./advanced.md){ .md-button .md-button--primary }
