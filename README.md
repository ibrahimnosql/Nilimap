# Nilimap

**Nilimap** is a blazing-fast, two-phase, native [Nili](https://github.com/ibrahimnosql/nili) network scanner, deep protocol inspector, and hands-on networking lab — built with full **RustScan feature parity** for **authorized own-network inventory and protocol education**.

Zero external `curl`, zero C glue. Runs directly on nonblocking Linux `poll()` multiplexing + direct IPv4 fast path + automatic `RLIMIT_NOFILE` scaling + Nili's native `std.net`, `std.tls`, `std.http`, `std.json`, `std.random`, and `std.thread` modules.

> **Authorized Use Notice**: Nilimap is intended strictly for your own hosts, loopback interfaces, and explicitly authorized lab networks.

## Observed Local Benchmark (127.0.0.1:20001-25000, 15 listeners)

Measured on Linux x86-64 via `make bench` (`tests/bench_vs_tools.sh`):

| Tool | Time | Throughput | Accuracy | Missed / Extra |
| --- | ---: | ---: | --- | --- |
| **nilimap (random)** | **36 ms** | **~138,888 p/s** | 15/15 | 0 / 0 |
| **nilimap (serial)** | **37 ms** | **~135,135 p/s** | 15/15 | 0 / 0 |
| nmap (`-T4 -Pn -n`) | 74 ms | ~67,567 p/s | 15/15 | 0 / 0 |
| rustscan (`-b 2048 -t 250`) | 174 ms | ~28,735 p/s | 15/15 | 0 / 0 |

*(Loopback numbers only; real WAN/LAN throughput depends on RTT, kernel limits, and packet loss.)*

## RustScan-Parity Features

- **Phase 1 — Ultra-fast `poll()` Multiplexed TCP Engine** (`src/fast_poll.nili`): direct IPv4 `sockaddr_in` fast path (no `getaddrinfo` overhead), automatic `RLIMIT_NOFILE` scaling (`-u / --ulimit`), batch clamping to prevent `EMFILE` drops, zero fd leaks.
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
