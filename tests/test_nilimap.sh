#!/bin/sh
set -eu
nili=${1:-/home/ibrahim/opensource/nili/build/nili}
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$nili" build "$root/src/main.nili" -o "$tmp/nilimap"

# 1. Protocol education topics.
for topic in tcp udp dns http tls ws; do
    "$tmp/nilimap" learn "$topic" | grep -q "==="
done

# 2. Native DNS lookup.
"$tmp/nilimap" dns 127.0.0.1 | grep -q "127.0.0.1"

# 3. Temporary loopback banner server (SSH) and HTTP server.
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
        using conn = listener.accept_timeout(i32(5000)).unwrap() {
            banner = to_bytes("SSH-2.0-NilimapLab\r\n");
            conn.write_all(&banner, i32(2000)).unwrap();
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
        for _ in 0..2 {
            using conn = listener.accept_timeout(i32(5000)).unwrap() {
                match http.read_request(&conn, i32(500)) {
                    Ok(_) => {
                        headers: Vec[http.Header] = Vec.new();
                        body = to_bytes("nilimap-http-ok");
                        http.write_response(&conn, 200, "OK", &headers, &body, i32(1000)).unwrap();
                    }
                    Err(_) => {}
                }
            }
        }
    }
}
EOF

# Find an unused ephemeral port by binding & closing.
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
"$nili" build "$tmp/free_port.nili" -o "$tmp/free_port"
closed_port=$("$tmp/free_port")

"$tmp/banner_srv" "$tmp/bport" &
bpid=$!
"$tmp/http_srv" "$tmp/hport" &
hpid=$!
trap 'kill "$bpid" "$hpid" 2>/dev/null || true; rm -rf "$tmp"' EXIT

for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    test -s "$tmp/bport" && test -s "$tmp/hport" && break
    sleep 0.05
done
bport=$(cat "$tmp/bport")
hport=$(cat "$tmp/hport")

# 4. Concurrent port inspection + banner grabbing + JSON output.
report=$("$tmp/nilimap" inspect 127.0.0.1 --ports "$bport,$closed_port,$hport" --timeout 300 --banner --json)
python3 -c '
import json, sys
data = json.loads(sys.argv[1])
bport, cport, hport = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
by_port = {r["port"]: r for r in data["results"]}
assert by_port[bport]["open"] is True, by_port[bport]
assert by_port[bport]["service"] == "ssh", by_port[bport]
assert "SSH-2.0-NilimapLab" in by_port[bport]["banner"], by_port[bport]
assert by_port[cport]["open"] is False, by_port[cport]
assert by_port[hport]["open"] is True, by_port[hport]
' "$report" "$bport" "$closed_port" "$hport"

# 5. Native HTTP/1.1 probe.
http_out=$("$tmp/nilimap" http "http://127.0.0.1:$hport/")
printf '%s\n' "$http_out" | grep -q "200"
printf '%s\n' "$http_out" | grep -q "nilimap-http-ok"

wait "$bpid" || true
wait "$hpid" || true
printf 'Nilimap protocol guides, DNS, concurrent inspector and HTTP tests passed\n'
