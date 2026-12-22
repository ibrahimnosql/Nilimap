# Nilimap

**Nilimap** is an ultra-fast, two-phase, native [Nili](https://github.com/ibrahimnosql/nili) network scanner, deep protocol inspector, and live networking lab — built with full **RustScan feature parity** for **authorized own-network inventory and protocol education**.

Compiled with `-O3` over a **Multi-Shard O(1) Linux `epoll` Sliding-Window Reactor** with direct IPv4 fast path, automatic `RLIMIT_NOFILE` scaling, and optional SRTT adaptive timeouts. Zero external `curl`, zero C glue.

> **Authorized Use Notice**: Nilimap is intended strictly for your own hosts, loopback interfaces, and explicitly authorized lab networks.

## Observed Local Benchmarks (Linux x86-64 loopback, `-O3`)

### Full 65,535 ports (`127.0.0.1:1-65535`)

| Tool | Time | Throughput |
| --- | ---: | ---: |
| **nilimap (default multi-shard `epoll`)** | **134 ms** | **~489,067 p/s** |
| **nilimap (`--shards 4 -b 4096`)** | **215 ms** | **~304,813 p/s** |
| **nilimap (`--shards 1 -b 2048`)** | 537 ms | ~122,039 p/s |
| nmap (`-T4 -Pn -n`) | 562 ms | ~116,610 p/s |
| rustscan (`-b 2048`) | 1,860 ms | ~35,233 p/s |

### 5,000 ports (`127.0.0.1:20001-25000`, 15 real listeners — `make bench`)

| Tool | Time | Throughput | Accuracy | Missed / Extra |
| --- | ---: | ---: | --- | --- |
| **nilimap (serial)** | **53 ms** | **~94,339 p/s** | 15/15 | 0 / 0 |
| **nilimap (random)** | **53 ms** | **~94,339 p/s** | 15/15 | 0 / 0 |
| nmap (`-T4 -Pn -n`) | 64 ms | ~78,125 p/s | 15/15 | 0 / 0 |
| rustscan (`-b 2048 -t 250`) | 169 ms | ~29,585 p/s | 15/15 | 0 / 0 |

*(Loopback measurements only; real LAN/WAN speed depends on RTT, packet loss, and firewall rate limits.)*

## Features & Architecture

- **Multi-Shard O(1) Linux `epoll` Reactor** (`src/fast_poll.nili`): auto-scales across CPU cores (up to 8 shards for >=1024 jobs), interleaved multi-host `(port, host)` queue, direct IPv4 `sockaddr_in` fast path, auto `RLIMIT_NOFILE` raising, optional `--adaptive` SRTT timeout tuning, zero fd leaks.
- **Deep Open-Port Inspection** (`src/probes.nili`):
  - Passive banners (SSH, SMTP, FTP, IMAP, POP3, MySQL, VNC) & active probes (Redis `PING`, Memcached `version`)
  - **Deep OpenSSL TLS / X.509**: protocol version, cipher suite, public key bits (`EVP_PKEY_get_bits`), expiry date (`notAfter`), Subject, Issuer, weak TLS warning, optional CA/SNI verification
  - **Deep HTTP + `httpstat` timing breakdown**: `DNS` / `TCP` / `TLS` / `TTFB` / `Total` ms, `Server`, `X-Powered-By`, HTML `<title>`, and security headers (`HSTS`, `CSP`, `XFO`, `XCTO`)
- **Native RFC 1035 Binary DNS Dissector** (`src/dns_wire.nili`): `nilimap dns-wire <server> <domain> [--port <p>] [--type A|AAAA|TXT|MX|NS|CNAME]`
- **Continuous Drift Monitor** (`watch`): `nilimap watch <target> --ports <spec> [--interval <ms>] [--count <n>]`
- **Live Loopback Protocol Lab** (`src/lab.nili`): `nilimap lab [tcp|udp|http|ws|all]`
- **Full RustScan CLI Parity**: `-a`, `-p`, `-r`, `--top`, `-e`, `-x`, `-b`, `-t`, `--tries`, `-u`, `--scan-order serial|random`, `-g`, `--accessible`, `-c <config>`, `-- <cmd...>`, `--profile fast|balanced|thorough`, `--adaptive`, `--shards`.
- **6 Output Formats**: `table`, `json`, `csv`, `md`, `grep` (Nmap `-oG`), `rustscan` (`-g`).
- **Inventory Drift Diff**: `nilimap diff baseline.json current.json`.
- **Protocol Lab Guides**: `nilimap learn [tcp|udp|dns|http|tls|ws|cidr|poll|all]`.

## Build, Test & Benchmark

```sh
make build
make test
make bench
```
