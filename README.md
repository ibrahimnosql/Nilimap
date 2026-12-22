<div align="center">

# Nilimap

**High-speed native port scanner, deep TLS/HTTP inspector, and protocol lab written in [Nili](https://github.com/ibrahimnosql/nili).**  
Multi-shard Linux `epoll` reactor, full RustScan CLI parity, OpenSSL X.509 & `httpstat` inspection, and RFC 1035 DNS dissector.

![Nili](https://img.shields.io/badge/language-Nili-38bdf8?style=flat-square)
![Reactor](https://img.shields.io/badge/reactor-Linux%20epoll-1e293b?style=flat-square&logo=linux&logoColor=white)
![Throughput](https://img.shields.io/badge/loopback-546k%20p%2Fs-fbbf24?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-818cf8?style=flat-square)

[Benchmarks](#observed-local-benchmarks-linux-x86-64-loopback--o3) · [Comparison](#nilimap-vs-rustscan-vs-nmap) · [CLI](#quickstart--cli-reference) · [Architecture](#architecture)

</div>

> **Authorized Use Only**: Use Nilimap strictly against your own hosts, loopback interfaces, and explicitly authorized lab networks. It does not include exploit, evasion, or spoofing features.

![Nilimap Deep Scan, X.509 & httpstat](assets/nilimap-scan.png)

## Interactive HTML Inventory Report (`--format html`)

![Nilimap Interactive HTML Report](assets/nilimap-report.png)

## HTTP Security Audit, X.509 SAN/SHA-256 & TCP Ping

![Nilimap Security Audit, X.509 SAN/SHA-256 & TCP Ping](assets/nilimap-audit.png)

## Observed Local Benchmarks (Linux x86-64 loopback, `-O3`)

### Full 65,535 ports (`127.0.0.1:1-65535`)

| Tool | Time | Throughput |
| --- | ---: | ---: |
| **nilimap (default multi-shard `epoll`)** | **120–137 ms** | **~478,000–546,125 p/s** |
| **nilimap (`--shards 4 -b 4096`)** | **215 ms** | **~304,813 p/s** |
| **nilimap (`--shards 1 -b 2048`)** | 537 ms | ~122,039 p/s |
| nmap (`-T4 -Pn -n`) | 562 ms | ~116,610 p/s |
| rustscan (`-b 2048`) | 1,860 ms | ~35,233 p/s |

### 5,000 ports (`127.0.0.1:20001-25000`, 15 real listeners — `make bench`)

| Tool | Time | Throughput | Accuracy | Missed / Extra |
| --- | ---: | ---: | --- | --- |
| **nilimap (serial)** | **41 ms** | **121,951 p/s** | 15/15 | 0 / 0 |
| **nilimap (random)** | **60 ms** | **83,333 p/s** | 15/15 | 0 / 0 |
| nmap (`-T4 -Pn -n`) | 64 ms | 78,125 p/s | 15/15 | 0 / 0 |
| rustscan (`-b 2048 -t 250`) | 170 ms | 29,411 p/s | 15/15 | 0 / 0 |

*(Loopback measurements only; real LAN/WAN speed depends on RTT, packet loss, and firewall rate limits.)*

![Nilimap Benchmark vs Nmap & RustScan](assets/nilimap-bench.png)

## Nilimap vs RustScan vs Nmap

| Capability | Nilimap | RustScan | Nmap |
| --- | :---: | :---: | :---: |
| Multi-shard O(1) `epoll` sliding window | ✅ | ❌ (`async` single pool) | ❌ (`select`/`poll`) |
| RustScan CLI & `-g` / `--` handoff parity | ✅ | ✅ | N/A |
| Adaptive SRTT timeout (`--adaptive`) | ✅ | ❌ | ✅ |
| OpenSSL X.509 (`KeyBits`, `Expires`, Subject/Issuer) | ✅ | ❌ | via NSE |
| Built-in `httpstat` timing (`DNS/TCP/TLS/TTFB/Total`) | ✅ | ❌ | ❌ |
| Native RFC 1035 binary DNS dissector (`dns-wire`) | ✅ | ❌ | via NSE |
| Continuous drift monitor (`watch`) & JSON `diff` | ✅ | ❌ | `ndiff` (separate) |
| Live loopback protocol lab & ASCII guides (`lab`/`learn`) | ✅ | ❌ | ❌ |
| 8 output formats (`table`, `json`, `csv`, `md`, `grep`, `rustscan`, `html`, `xml`) | ✅ | `greppable`/text | normal/XML/grep |

## Live Protocol Dissector & Lab

![Nilimap RFC 1035 DNS Dissector & Live Lab](assets/nilimap-protocol-lab.png)

`./build/nilimap lab tcp` shows each side reading through EOF and the server
replying after the client closes only its write side. `lab udp` shows how a
short read discards the rest of one datagram, and how a zero-byte datagram
differs from TCP EOF. `lab http` reads the chunked response in at most five
bytes at a time to show that TCP reads need not align with HTTP chunks.
`lab ws` shows the actual WebSocket upgrade using the RFC example nonce,
followed by text, Ping/Pong and a clean close. The lessons bind to
ephemeral loopback ports.
Run `sh tests/test_lab.sh` to verify the lessons without running an inventory scan.

## Quickstart & CLI Reference

```sh
# Fast 65k-port loopback inventory
./build/nilimap scan 127.0.0.1 -r 1-65535 --open-only

# Deep inspection with banners, HTTP timing/security headers, and TLS X.509
./build/nilimap scan 127.0.0.1 -p 22,80,443 --banner --http-probe --tls-probe --open-only

# Using a sample config file
./build/nilimap scan -c examples/nilimap.conf -a 127.0.0.1 -p 22,80,443,8080

# RustScan greppable output & native argv handoff to nmap
./build/nilimap scan 127.0.0.1 --top 100 -g --no-banner
./build/nilimap scan 127.0.0.1 -p 22,80,443 -- -sV -Pn

# Rate-limited scan & Nmap-compatible XML output (-oX)
./build/nilimap scan 127.0.0.1 -p 22,80,443 --rate 2000 --format xml --out scan.xml

# Interactive dark-mode HTML5 inventory report
./build/nilimap scan 127.0.0.1 -p 22,80,443,3306,5432 --banner --http-probe --tls-probe --format html --out report.html

# TCP handshake ping with jitter & sparkline
./build/nilimap ping 127.0.0.1 443 --count 10 --interval 200

# IPv4 CIDR / subnet calculator
./build/nilimap cidr 192.168.1.42/24

# Continuous drift monitor & JSON baseline diff
./build/nilimap watch 127.0.0.1 --ports 22,80,443 --interval 2000 --count 5
./build/nilimap diff baseline.json current.json

# HTTP security posture audit (redirects, headers, cookies, security.txt, grade)
./build/nilimap audit https://example.com

# Protocol tools & interactive learning
./build/nilimap dns-wire 127.0.0.1 example.com --port 5353 --type A
./build/nilimap http http://127.0.0.1:8080/
./build/nilimap tls 127.0.0.1 8443 --no-verify
./build/nilimap lab all
./build/nilimap learn poll
```

### Subcommands

| Subcommand | Purpose |
| --- | --- |
| `scan` *(aliases: `inspect`, `rustscan`)* | Multi-shard `epoll` port scanner + parallel Phase 2 deep inspector (SSH, HTTP, TLS/X.509, MySQL v10, PostgreSQL SSLRequest, Redis, Memcached) + `--format html` + `--` handoff |
| `ping` | TCP handshake latency probe with packet loss %, min/avg/p50/p95/max, jitter, and Unicode sparkline (`▁▂▃▄▅▆▇█`) |
| `cidr` | IPv4 CIDR / subnet calculator (network, broadcast, netmask, wildcard, usable range, RFC scope classification) |
| `watch` | Periodic drift monitoring across a target & port spec |
| `dns-wire` | Hand-written RFC 1035 binary DNS packet encoder/decoder (`A`, `AAAA`, `TXT`, `MX`, `NS`, `CNAME`, `PTR`, `SOA`, `SRV`, `CAA`) with automatic `TC=1` TCP fallback |
| `audit` | HTTP/HTTPS security posture auditor (redirect chain, HSTS/CSP/XFO/XCTO, cookie flags, `security.txt`/`robots.txt`, grade `A+`..`F`) |
| `http` | `httpstat`-style HTTP timing breakdown + `<title>` + security headers |
| `tls` | Deep OpenSSL TLS/X.509 inspection (`protocol`, `cipher`, `KeyBits`, `NotBfr`, `Expires`, `SAN`, `SHA256`, `self-signed`, CA/SNI verify) |
| `udp` | Authorized UDP probe helper |
| `dns` | Hostname resolver |
| `diff` | Compare two JSON scan snapshots (`added` / `removed` / `changed`) |
| `lab` | Live loopback protocol demos (`tcp`, `udp`, `http`, `ws`, `all`) |
| `learn` | Offline ASCII protocol guides (`tcp`, `udp`, `dns`, `http`, `tls`, `ws`, `cidr`, `poll`, `all`) |

### Configuration File

See [`examples/nilimap.conf`](examples/nilimap.conf) for an annotated `key = value` config (`batch_size`, `timeout_ms`, `tries`, `scan_order`, `profile`, `shards`, `adaptive`, `format`).

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the multi-shard `epoll` sliding-window reactor, SRTT adaptive timeout design, two-phase deep inspection pipeline, and RFC 1035 DNS wire dissector.

## Build, Test & Benchmark

```sh
make build    # compiles build/nilimap with -O3
make test     # full functional test suite (epoll, TLS, audit, SMTP, MQTT, DNS TCP fallback, ping, cidr, lab)
make bench    # head-to-head 5,000-port benchmark vs nmap & rustscan
make install  # installs nilimap + bash/zsh completions into $(PREFIX) (/usr/local)
```
