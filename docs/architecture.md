# Nilimap Architecture

Nilimap is a two-phase, native [Nili](https://github.com/ibrahimnosql/nili) network inventory CLI and protocol inspector built without external `curl` or C glue.

```mermaid
flowchart LR
    Targets["Target & Port Parser\n(src/targets.nili)"] --> Reactor["Multi-Shard O(1) epoll Reactor\n(src/fast_poll.nili)"]
    Reactor -->|"Open (host, port) + RTT"| Inspector["Phase 2 Deep Inspector\n(src/probes.nili)"]
    Inspector -->|"TLS / X.509"| OpenSSL["libssl / libcrypto"]
    Inspector -->|"HTTP + httpstat"| HTTP["DNS / TCP / TLS / TTFB / Total"]
    Inspector -->|"Banners & Probes"| Services["SSH / SMTP / FTP / Redis / Memcached"]
    Inspector --> Format["6 Output Formats\n(table, json, csv, md, grep, rustscan)"]
```

## Phase 1: Multi-Shard O(1) Linux `epoll` Reactor (`src/fast_poll.nili`)

Instead of blocking threads or hitting `poll()`'s `O(N)` kernel scan barrier per batch, Nilimap drives a **sliding-window `epoll` reactor**:

- **Auto sharding**: Splits jobs (`>= 1024`) across up to **8 shards** via `std.thread.each` with disjoint per-shard result vectors (zero locks on the hot path).
- **Direct IPv4 fast path**: Builds `sockaddr_in` directly in memory for dotted-quad IPv4 literals, avoiding `getaddrinfo` overhead.
- **Sliding window**: Keeps up to `batch_size` nonblocking TCP `connect()` sockets in flight simultaneously. As soon as one fd completes (`EPOLLOUT`/`EPOLLERR`/`EPOLLHUP`), it immediately closes it and launches the next `(host, port)` job.
- **Interleaved target queue**: Round-robins across hosts per port so large CIDR sweeps do not hammer a single host sequentially.
- **Auto `RLIMIT_NOFILE` scaling**: Raises the soft file-descriptor limit automatically (e.g. `8192+`) when allowed by the kernel hard limit.
- **Adaptive SRTT timeouts (`--adaptive`)**: Tracks smoothed RTT across completed connections to tighten or relax timeouts dynamically.
- **Zero fd leaks**: Every fd is tracked and closed immediately on completion, error, or timeout.

## Phase 2: Parallel Deep Protocol & X.509 Inspection (`src/probes.nili`)

Only confirmed-open ports enter Phase 2, running concurrently across CPU cores via `std.thread.map`:

- **Passive banner grabbing**: SSH, SMTP, FTP, IMAP, POP3, VNC.
- **Database protocol dissection**: **MySQL Handshake v10** (extracts server version string from protocol `0x0a` greeting) and **PostgreSQL v3 SSLRequest** (`0x04d2162f`, distinguishes TLS-enabled `'S'` vs cleartext `'N'`).
- **Active protocol probes**: Redis (`PING`), Memcached (`version`), HTTP/HTTPS.
- **OpenSSL TLS / X.509**: Protocol version, cipher suite, public key size (`EVP_PKEY_get_bits`), validity (`NotBefore`/`NotAfter`), Subject Alternative Names (`X509_get_ext_by_NID` / `X509V3_EXT_print`), **SHA-256 certificate fingerprint** (`X509_digest`), Subject, Issuer, `self-signed` detection, weak TLS warning, and optional CA/SNI verification.
- **SMTP `EHLO` / `STARTTLS`**: Sends `EHLO` after a `220` greeting on SMTP ports to detect advertised `STARTTLS` support.
- **`httpstat`-style timing breakdown**: Measures `DNS`, `TCP`, `TLS`, `TTFB`, and `Total` milliseconds plus `<title>`, `Server`, `X-Powered-By`, and security headers (`HSTS`, `CSP`, `XFO`, `XCTO`).

## Reporting & Utilities

- **`src/report.nili`**: Self-contained dark-mode HTML5 inventory report (`--format html`) with KPI cards, live search, and state filters, plus Nmap-compatible XML (`--format xml`).
- **`src/fast_poll.nili` token bucket**: Optional `--rate <pps>` millisecond token-bucket pacing (divided evenly across shards; zero overhead when `0`).
- **`src/ping.nili`**: TCP handshake ping (`nilimap ping`) with packet loss, min/avg/p50/p95/max, jitter, and Unicode sparkline histogram.
- **`src/cidr_calc.nili`**: IPv4 CIDR calculator (`nilimap cidr`) with netmask, wildcard, usable host range, and RFC scope classification.
- **`src/audit.nili`**: HTTP/HTTPS security posture auditor (`nilimap audit`) following redirect chains, checking HSTS/CSP/XFO/XCTO, cookie hardening flags, `/.well-known/security.txt`, `/robots.txt`, and computing an `A+`..`F` score.

## Native Protocol Education & Diagnostics

- **`src/dns_wire.nili`**: Hand-written RFC 1035 binary DNS packet encoder/decoder supporting `A`, `AAAA`, `TXT`, `MX`, `NS`, `CNAME`, `PTR`, `SOA`, `SRV`, `CAA`, `0xC0` compression pointers, and automatic **TCP fallback** (`TC=1`, RFC 1035 Section 4.2.2).
- **`src/lab.nili`**: Live loopback protocol demonstrations (`tcp`, `udp`, `http`, `ws`, `all`).
- **`src/protocols.nili`**: Offline ASCII protocol guides (`learn [tcp|udp|dns|http|tls|ws|cidr|poll|all]`).
- **`src/diff.nili`**: JSON snapshot comparison (`diff baseline.json current.json`) and continuous drift monitoring (`watch`).
