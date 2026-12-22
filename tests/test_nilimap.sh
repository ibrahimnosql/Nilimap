#!/bin/sh
set -eu
nili=${1:-/home/ibrahim/opensource/nili/build/nili}
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$nili" build "$root/src/main.nili" -o "$tmp/nilimap"
"$tmp/nilimap" version | grep -q "0.2.0"

# 1. Protocol education lab topics.
for topic in tcp udp dns http tls ws cidr; do
    "$tmp/nilimap" learn "$topic" | grep -q "==="
done

# 2. Native DNS lookup.
"$tmp/nilimap" dns 127.0.0.1 | grep -q "127.0.0.1"

# 3. Generate temporary self-signed cert for TLS test.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" \
    -days 1 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" >/dev/null 2>&1

# 4. Loopback test servers (SSH banner, HTTP, UDP echo, TLS).
cat > "$tmp/banner_srv.nili" <<'EOF'
import std.net;
func to_bytes(s: str) -> Vec[u8] {
    mut out: Vec[u8] = Vec.new();
    for b in s.bytes() { out.push(b); }
    return out;
}
func main() {
    port_file = arg(1);
    using listener = net.tcp_listen("127.0.0.1", u16(0)).unwrap() {
        write_file(port_file, f"{listener.local_addr().port}").unwrap();
        for _ in 0..3 {
            match listener.accept_timeout(i32(8000)) {
                Ok(conn) => {
                    using c = conn {
                        banner = to_bytes("SSH-2.0-NilimapLab\r\n");
                        c.write_all(&banner, i32(2000)).unwrap();
                    }
                }
                Err(_) => {}
            }
        }
    }
}
EOF

cat > "$tmp/http_srv.nili" <<'EOF'
import std.net;
import std.http;
func to_bytes(s: str) -> Vec[u8] {
    mut out: Vec[u8] = Vec.new();
    for b in s.bytes() { out.push(b); }
    return out;
}
func main() {
    port_file = arg(1);
    using listener = net.tcp_listen("127.0.0.1", u16(0)).unwrap() {
        write_file(port_file, f"{listener.local_addr().port}").unwrap();
        for _ in 0..6 {
            match listener.accept_timeout(i32(8000)) {
                Ok(conn) => {
                    using c = conn {
                        match http.read_request(&c, i32(500)) {
                            Ok(_) => {
                                mut headers: Vec[http.Header] = Vec.new();
                                headers.push(http.Header { name: String.from("Server"), value: String.from("AkisTest") });
                                body = to_bytes("nilimap-http-ok");
                                http.write_response(&c, 200, "OK", &headers, &body, i32(1000)).unwrap();
                            }
                            Err(_) => {}
                        }
                    }
                }
                Err(_) => {}
            }
        }
    }
}
EOF

cat > "$tmp/udp_srv.nili" <<'EOF'
import std.net;
func to_bytes(s: str) -> Vec[u8] {
    mut out: Vec[u8] = Vec.new();
    for b in s.bytes() { out.push(b); }
    return out;
}
func main() {
    port_file = arg(1);
    using sock = net.udp_bind("127.0.0.1", u16(0)).unwrap() {
        write_file(port_file, f"{sock.local_addr().port}").unwrap();
        pkt = sock.recv_from(128, i32(8000)).unwrap();
        reply = to_bytes("udp-pong");
        sock.send_to(&reply, &pkt.from, i32(2000)).unwrap();
    }
}
EOF

cat > "$tmp/tls_srv.nili" <<'EOF'
import std.tls;
func main() {
    cert = arg(1);
    key = arg(2);
    port_file = arg(3);
    using listener = tls.listen("127.0.0.1", u16(0), cert, key).unwrap() {
        write_file(port_file, f"{listener.local_port()}").unwrap();
        using conn = listener.accept_timeout(i32(8000)).unwrap() {}
    }
}
EOF

cat > "$tmp/free_port.nili" <<'EOF'
import std.net;
func main() {
    using listener = net.tcp_listen("127.0.0.1", u16(0)).unwrap() {
        print(listener.local_addr().port);
    }
}
EOF

"$nili" build "$tmp/banner_srv.nili" -o "$tmp/banner_srv"
"$nili" build "$tmp/http_srv.nili" -o "$tmp/http_srv"
"$nili" build "$tmp/udp_srv.nili" -o "$tmp/udp_srv"
"$nili" build "$tmp/tls_srv.nili" -o "$tmp/tls_srv"
"$nili" build "$tmp/free_port.nili" -o "$tmp/free_port"
closed_port=$("$tmp/free_port")

"$tmp/banner_srv" "$tmp/bport" &
bpid=$!
"$tmp/http_srv" "$tmp/hport" &
hpid=$!
"$tmp/udp_srv" "$tmp/uport" &
upid=$!
"$tmp/tls_srv" "$tmp/cert.pem" "$tmp/key.pem" "$tmp/tport" &
tpid=$!
trap 'kill "$bpid" "$hpid" "$upid" "$tpid" 2>/dev/null || true; rm -rf "$tmp"' EXIT

for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25; do
    test -s "$tmp/bport" && test -s "$tmp/hport" && test -s "$tmp/uport" && test -s "$tmp/tport" && break
    sleep 0.05
done
bport=$(cat "$tmp/bport")
hport=$(cat "$tmp/hport")
uport=$(cat "$tmp/uport")
tport=$(cat "$tmp/tport")

# 5. Fast batched scan with banner + HTTP HEAD probe + JSON output file.
"$tmp/nilimap" scan 127.0.0.1/32 --ports "$bport,$closed_port,$hport" --batch-size 4 --retries 1 --timeout 300 --banner --http-probe --format json --out "$tmp/snap1.json" >/dev/null
python3 -c '
import json, sys
data = json.load(open(sys.argv[1]))
bport, cport, hport = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
assert data["total_probed"] == 3 and data["open_count"] == 2, data
by_port = {r["port"]: r for r in data["results"]}
assert by_port[bport]["open"] is True and by_port[bport]["service"] == "ssh", by_port[bport]
assert "SSH-2.0-NilimapLab" in by_port[bport]["banner"], by_port[bport]
assert by_port[cport]["open"] is False, by_port[cport]
assert by_port[hport]["open"] is True and by_port[hport]["service"] == "http", by_port[hport]
assert "AkisTest" in by_port[hport]["banner"], by_port[hport]
' "$tmp/snap1.json" "$bport" "$closed_port" "$hport"

# 6. Multi-format output checks (CSV, Markdown, Table) + --targets-file + --open-only.
printf '# lab hosts\n127.0.0.1\n' > "$tmp/targets.txt"
"$tmp/nilimap" scan --targets-file "$tmp/targets.txt" --ports "$bport,$closed_port" --open-only --format csv | grep -q ",open,"
"$tmp/nilimap" scan 127.0.0.1 --ports "$bport,$closed_port" --format md | grep -q "| Host | Port |"
"$tmp/nilimap" scan 127.0.0.1 --ports "$hport" --format table | grep -q "ports/s"

# 7. UDP probe check.
"$tmp/nilimap" udp 127.0.0.1 "$uport" --data ping-udp --timeout 1000 | grep -q "udp-pong"

# 8. Verified TLS handshake check.
"$tmp/nilimap" tls 127.0.0.1 "$tport" --ca "$tmp/cert.pem" --timeout 2000 | grep -q "TLS handshake OK"

# 9. Native HTTP/1.1 probe check.
"$tmp/nilimap" http "http://127.0.0.1:$hport/" | grep -q "nilimap-http-ok"

# 10. Baseline drift diff check.
python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
# Close banner port and open a synthetic 9999 service in snap2
out = [r for r in d["results"] if r["port"] != int(sys.argv[3])]
out.append({"host":"127.0.0.1","port":9999,"proto":"tcp","open":True,"state":"open","latency_ms":1,"service":"custom","banner":"v1"})
d["results"] = out
json.dump(d, open(sys.argv[2], "w"))
' "$tmp/snap1.json" "$tmp/snap2.json" "$bport"
diff_out=$("$tmp/nilimap" diff "$tmp/snap1.json" "$tmp/snap2.json")
printf '%s\n' "$diff_out" | grep -q "+ OPENED: 127.0.0.1:9999"
printf '%s\n' "$diff_out" | grep -q -- "- CLOSED: 127.0.0.1:$bport"

wait "$bpid" || true
wait "$hpid" || true
wait "$upid" || true
wait "$tpid" || true
printf 'Nilimap v0.2.0 full suite passed (batched TCP, CIDR, presets, banner/HTTP/UDP/TLS probes, JSON/CSV/MD/table, diff, protocol lab)\n'
