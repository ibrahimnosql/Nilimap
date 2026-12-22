# Nilimap

**Nilimap** is a blazing-fast, two-phase, native [Nili](https://github.com/ibrahimnosql/nili) network scanner, deep protocol inspector, and hands-on networking lab — built with full **RustScan feature parity** for **authorized own-network inventory and protocol education**.

Zero external `curl`, zero C glue. Runs directly on an **O(1) Linux `epoll` sliding-window reactor** + direct IPv4 fast path + automatic `RLIMIT_NOFILE` scaling + Nili's native `std.net`, `std.tls`, `std.http`, `std.json`, `std.random`, and `std.thread` modules.

> **Authorized Use Notice**: Nilimap is intended strictly for your own hosts, loopback interfaces, and explicitly authorized lab networks.

## Observed Local Benchmarks (Linux x86-64 loopback)

### 5,000 ports (`127.0.0.1:20001-25000`, 15 real listeners — `make bench`)

| Tool | Time | Throughput | Accuracy | Missed / Extra |
| --- | ---: | ---: | --- | --- |
| **nilimap (random)** | **42 ms** | **~119,047 p/s** | 15/15 | 0 / 0 |
| **nilimap (serial)** | **44 ms** | **~113,636 p/s** | 15/15 | 0 / 0 |
| nmap (`-T4 -Pn -n`) | 65 ms | ~76,923 p/s | 15/15 | 0 / 0 |
| rustscan (`-b 2048 -t 250`) | 176 ms | ~28,409 p/s | 15/15 | 0 / 0 |

### Full 65,535 ports (`127.0.0.1:1-65535`)

| Tool | Time | Throughput |
| --- | ---: | ---: |
| **nilimap (default)** | **529 ms** | **~123,884 p/s** |
| **nilimap (`-b 4096`)** | **534 ms** | **~122,724 p/s** |
| nmap (`-T4 -Pn -n`) | 568 ms | ~115,378 p/s |
| rustscan (`-b 2048`) | 1,874 ms | ~34,970 p/s |

*(Loopback numbers only; real LAN/WAN throughput depends on RTT, packet loss, and firewall rate limits. Note that Linux loopback can also report transient self-connects in the ephemeral port range during full `1-65535` sweeps; `tests/bench_vs_tools.sh` uses a non-ephemeral range for exact accuracy checks.)*

## Architecture

- **Phase 1 — O(1) Linux `epoll` Sliding-Window Reactor** (`src/fast_poll.nili`): interleaved multi-host `(port, host)` job queue, direct IPv4 `sockaddr_in` fast path (no `getaddrinfo` overhead), automatic `RLIMIT_NOFILE` raising (up to 8192+ by default), continuous window refill (zero batch barriers), zero-alloc `open_only` mode, and zero fd leaks.
- **Phase 2 — Deep Inspection on Open Ports Only** (`src/probes.nili`): passive banners (SSH, SMTP, FTP, IMAP, POP3, MySQL, VNC), active probes (Redis `PING`, Memcached `version`, HTTP headers/title/security headers `HSTS`/`CSP`/`XFO`/`XCTO`), and OpenSSL TLS/X.509 metadata (protocol version, cipher suite, Subject & Issuer, optional CA/SNI verification).
- **Full RustScan CLI Flags**:
  - `-a / --addresses`, `-p / --ports`, `-r / --range`, `--top` / `--top-ports`
  - `-e / --exclude-ports`, `-x / --exclude-addresses`, `--targets-file`
  - `-b / --batch-size`, `-t / --timeout`, `--tries` / `--retries`, `-u / --ulimit`
  - `--scan-order serial|random` (Fisher-Yates via `std.random`)
  - `-g / --greppable` (`host -> [p1,p2,...]`), `--accessible` / `--no-banner`
  - `-c / --config <file>` (`key=value` defaults)
  - `-- <cmd/args...>` safe argv-native handoff (`nmap` or custom tool with `-p <open_ports>`)
- **6 Output Formats**: `table`, `json`, `csv`, `md`, `grep` (Nmap `-oG`), `rustscan` (`-g`).
- **Inventory Drift Diff**: `nilimap diff baseline.json current.json`.
- **Protocol Lab**: `nilimap learn [tcp|udp|dns|http|tls|ws|cidr|poll|all]`.

## Build, Test & Benchmark

```sh
make build
make test
make bench
```
