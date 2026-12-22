# Nilimap

**Nilimap** is a native [Nili](https://github.com/ibrahimnosql/nili) CLI tool for **authorized network inventory, service banner inspection, and hands-on network protocol education**.

Built directly on Nili's native `std.net`, `std.tls`, `std.http`, and `std.thread` modules — zero external `curl`, zero C glue.

> **Authorized Use Notice**: Nilimap is intended strictly for your own hosts, loopback interfaces, and explicitly authorized lab networks.

## Commands

```sh
nilimap help
nilimap learn [tcp|udp|dns|http|tls|ws|all]
nilimap dns <host>
nilimap http <url>
nilimap inspect <host> --ports <spec> [--timeout <ms>] [--banner] [--json]
```

(`scan` is accepted as an alias for `inspect`.)

## Build & Test

```sh
/path/to/nili build src/main.nili -o build/nilimap
sh tests/test_nilimap.sh /path/to/nili
```
