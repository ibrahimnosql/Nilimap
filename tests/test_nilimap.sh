#!/bin/sh
set -eu
nili=${1:-/home/ibrahim/opensource/nili/build/nili}
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$nili" build "$root/src/main.nili" -o "$tmp/nilimap"

# 1. Protocol lab topics including nonblocking poll() + live interactive labs.
for topic in tcp udp dns http tls ws cidr poll; do
    "$tmp/nilimap" learn "$topic" | grep -q "==="
done
for topic in tcp udp http ws; do
    "$tmp/nilimap" lab "$topic" | grep -q "LIVE LAB:"
done

# 1b. RFC 1035 binary DNS wire dissector against a local mock DNS responder.
cat > "$tmp/mock_dns.nili" <<'EOF'
import std.net;
func main() {
    port_file = arg(1);
    using sock = net.udp_bind("127.0.0.1", u16(0)).unwrap() {
        write_file(port_file, f"{sock.local_addr().port}").unwrap();
        pkt = sock.recv_from(512, i32(10000)).unwrap();
        // Echo query header + question, flip QR=1, ANCOUNT=1, append compression ptr + A 93.184.216.34
        mut resp: Vec[u8] = Vec.new();
        for b in pkt.data { resp.push(b); }
        resp[2] = u8(0x81); resp[3] = u8(0x80);
        resp[6] = u8(0x00); resp[7] = u8(0x01);
        resp.push(u8(0xc0)); resp.push(u8(0x0c)); // pointer to question QNAME
        resp.push(u8(0x00)); resp.push(u8(0x01)); // TYPE A
        resp.push(u8(0x00)); resp.push(u8(0x01)); // CLASS IN
        resp.push(u8(0x00)); resp.push(u8(0x00)); resp.push(u8(0x00)); resp.push(u8(60)); // TTL 60
        resp.push(u8(0x00)); resp.push(u8(0x04)); // RDLENGTH 4
        resp.push(u8(93)); resp.push(u8(184)); resp.push(u8(216)); resp.push(u8(34));
        sock.send_to(&resp, &pkt.from, i32(2000)).unwrap();
    }
}
EOF
"$nili" build "$tmp/mock_dns.nili" -o "$tmp/mock_dns"
"$tmp/mock_dns" "$tmp/dport" &
dpid=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    test -s "$tmp/dport" && break
    sleep 0.05
done
dport=$(cat "$tmp/dport")
dns_out=$("$tmp/nilimap" dns-wire 127.0.0.1 example.test --port "$dport" --type A --timeout 2000)
printf '%s\n' "$dns_out" | grep -q "93.184.216.34"
wait "$dpid" || true

# 2. Native DNS lookup.
"$tmp/nilimap" dns 127.0.0.1 | grep -q "127.0.0.1"

# 3. Generate temporary self-signed cert for deep TLS/X.509 test.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" \
    -days 1 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" >/dev/null 2>&1

# 4. Loopback test servers (SSH banner, HTTP with title & headers, UDP echo, TLS).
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
        for _ in 0..8 {
            match listener.accept_timeout(i32(10000)) {
                Ok(conn) => {
                    using c = conn {
                        banner = to_bytes("SSH-2.0-NilimapLab\r\n");
                        c.write_all(&banner, i32(1000));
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
        for _ in 0..10 {
            match listener.accept_timeout(i32(10000)) {
                Ok(conn) => {
                    using c = conn {
                        match http.read_request(&c, i32(500)) {
                            Ok(_) => {
                                mut headers: Vec[http.Header] = Vec.new();
                                headers.push(http.Header { name: String.from("Server"), value: String.from("AkisTest") });
                                headers.push(http.Header { name: String.from("X-Powered-By"), value: String.from("Akis") });
                                headers.push(http.Header { name: String.from("X-Content-Type-Options"), value: String.from("nosniff") });
                                body = to_bytes("<html><head><title>Nilimap Test</title></head><body>nilimap-http-ok</body></html>");
                                http.write_response(&c, 200, "OK", &headers, &body, i32(1000));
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
        pkt = sock.recv_from(128, i32(10000)).unwrap();
        reply = to_bytes("udp-pong");
        sock.send_to(&reply, &pkt.from, i32(2000)).unwrap();
    }
}
EOF

cat > "$tmp/tls_srv.nili" <<'EOF'
import std.tls;
extern func signal(sig: i32, handler: uint) -> uint;
func main() {
    ikwid { signal(i32(13), uint(1)); } // Ignore SIGPIPE when peer closes during handshake/shutdown.
    cert = arg(1);
    key = arg(2);
    port_file = arg(3);
    using listener = tls.listen("127.0.0.1", u16(0), cert, key).unwrap() {
        write_file(port_file, f"{listener.local_port()}").unwrap();
        while true {
            match listener.accept_timeout(i32(15000)) {
                Ok(conn) => {
                    using c = conn {}
                }
                Err(e) => {
                    if e.contains("timed out") { break; }
                }
            }
        }
    }
}
EOF

"$nili" build "$tmp/banner_srv.nili" -o "$tmp/banner_srv"
"$nili" build "$tmp/http_srv.nili" -o "$tmp/http_srv"
"$nili" build "$tmp/udp_srv.nili" -o "$tmp/udp_srv"
"$nili" build "$tmp/tls_srv.nili" -o "$tmp/tls_srv"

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

# 5. Deep scan with nonblocking poll() multiplexing, SSH banner + HTTP title/headers + TLS/X.509 metadata.
"$tmp/nilimap" scan 127.0.0.1/32 --profile thorough --ports "$bport,$hport,$tport,20000-20200" --ca "$tmp/cert.pem" --format json --out "$tmp/snap1.json" >/dev/null
python3 -c '
import json, sys
data = json.load(open(sys.argv[1]))
bport, hport, tport = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
assert data["total_probed"] == 204, data["total_probed"]
assert data["open_count"] >= 3, data
assert "latency_stats" in data and "p95_ms" in data["latency_stats"], data
by_port = {r["port"]: r for r in data["results"]}
assert by_port[bport]["open"] is True and by_port[bport]["service"] == "ssh", by_port[bport]
assert "SSH-2.0-NilimapLab" in by_port[bport]["banner"], by_port[bport]
assert by_port[hport]["open"] is True and by_port[hport]["service"] == "http", by_port[hport]
assert "AkisTest" in by_port[hport]["http"] and "Nilimap Test" in by_port[hport]["http"] and "XCTO" in by_port[hport]["http"], by_port[hport]
assert by_port[tport]["open"] is True and "TLSv" in by_port[tport]["tls"] and "CN=127.0.0.1" in by_port[tport]["tls"], by_port[tport]
' "$tmp/snap1.json" "$bport" "$hport" "$tport"

# 6. High-speed fast profile + all 5 output formats (table, json, csv, md, grep).
table_out=$("$tmp/nilimap" scan 127.0.0.1 --profile fast --ports "$bport,$hport,20000-20200" --format table)
printf '%s\n' "$table_out" | grep -q "ports/s"
printf '%s\n' "$table_out" | grep -q "RTT min="
"$tmp/nilimap" scan 127.0.0.1 --ports "$bport,$hport" --open-only --format csv | grep -q ",open,"
"$tmp/nilimap" scan 127.0.0.1 --ports "$bport,$hport" --format md | grep -q "| Host | Port |"
"$tmp/nilimap" scan 127.0.0.1 --ports "$bport,$hport" --format grep | grep -q "Host: 127.0.0.1 ()"

# 7. Dedicated deep TLS inspection CLI (protocol, cipher, key bits, expiry, subject).
tls_out=$("$tmp/nilimap" tls 127.0.0.1 "$tport" --ca "$tmp/cert.pem" --timeout 2000)
printf '%s\n' "$tls_out" | grep -q "TLS handshake OK"
printf '%s\n' "$tls_out" | grep -q "Cipher"
printf '%s\n' "$tls_out" | grep -q "KeyBits : 2048"
printf '%s\n' "$tls_out" | grep -q "NotBfr  :"
printf '%s\n' "$tls_out" | grep -q "Expires :"
printf '%s\n' "$tls_out" | grep -q "SAN     :.*DNS:localhost"
printf '%s\n' "$tls_out" | grep -q "SHA256  :"
printf '%s\n' "$tls_out" | grep -q "CN=127.0.0.1"
printf '%s\n' "$tls_out" | grep -q "self-signed certificate"

# 8. UDP probe check.
"$tmp/nilimap" udp 127.0.0.1 "$uport" --data ping-udp --timeout 1000 | grep -q "udp-pong"

# 9. Native HTTP/1.1 httpstat timing breakdown check.
http_out=$("$tmp/nilimap" http "http://127.0.0.1:$hport/")
printf '%s\n' "$http_out" | grep -q "DNS="
printf '%s\n' "$http_out" | grep -q "TCP="
printf '%s\n' "$http_out" | grep -q "TTFB="
printf '%s\n' "$http_out" | grep -q "Nilimap Test"
printf '%s\n' "$http_out" | grep -q "nilimap-http-ok"

# 9b. Continuous watch mode check (2 quick rounds).
watch_out=$("$tmp/nilimap" watch 127.0.0.1 --ports "$bport" --interval 30 --count 2)
printf '%s\n' "$watch_out" | grep -q "baseline:"
printf '%s\n' "$watch_out" | grep -q "no drift"

# 10. Baseline drift diff check.
python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
out = [r for r in d["results"] if r["port"] != int(sys.argv[3])]
out.append({"host":"127.0.0.1","port":9999,"proto":"tcp","open":True,"state":"open","latency_ms":1,"service":"custom","banner":"v1"})
d["results"] = out
json.dump(d, open(sys.argv[2], "w"))
' "$tmp/snap1.json" "$tmp/snap2.json" "$bport"
diff_out=$("$tmp/nilimap" diff "$tmp/snap1.json" "$tmp/snap2.json")
printf '%s\n' "$diff_out" | grep -q "+ OPENED: 127.0.0.1:9999"
printf '%s\n' "$diff_out" | grep -q -- "- CLOSED: 127.0.0.1:$bport"

# 11-14. HTML report, TCP ping (sparkline/jitter), CIDR calculator, PostgreSQL SSLRequest & MySQL Handshake v10.
cidr_out=$("$tmp/nilimap" cidr 192.168.1.42/24)
printf '%s\n' "$cidr_out" | grep -q "Network      : 192.168.1.0/24"
printf '%s\n' "$cidr_out" | grep -q "Broadcast    : 192.168.1.255"
printf '%s\n' "$cidr_out" | grep -q "Usable Hosts : 254"
printf '%s\n' "$cidr_out" | grep -q "Private (RFC 1918)"

python3 - "$tmp/db_ports" <<'PY' &
import socket, sys, threading, time
pfile = sys.argv[1]
pg = socket.socket(); pg.bind(("127.0.0.1", 0)); pg.listen(16); p_pg = pg.getsockname()[1]
my = socket.socket(); my.bind(("127.0.0.1", 0)); my.listen(16); p_my = my.getsockname()[1]
def serve_pg():
    while True:
        try:
            c, _ = pg.accept()
            data = c.recv(8)
            if data == b"\x00\x00\x00\x08\x04\xd2\x16\x2f":
                c.sendall(b"S")
            c.close()
        except Exception:
            break
def serve_my():
    pkt = b"\x0a8.4.3-nilimap\x00" + b"\x00" * 32
    hdr = len(pkt).to_bytes(3, "little") + b"\x00"
    while True:
        try:
            c, _ = my.accept()
            c.sendall(hdr + pkt)
            c.close()
        except Exception:
            break
threading.Thread(target=serve_pg, daemon=True).start()
threading.Thread(target=serve_my, daemon=True).start()
open(pfile, "w").write(f"{p_pg} {p_my}\n")
time.sleep(8)
PY
dbpid=$!
tries=0
while [ ! -s "$tmp/db_ports" ] && [ "$tries" -lt 100 ]; do sleep 0.05; tries=$((tries + 1)); done
read p_pg p_my < "$tmp/db_ports"

html_out=$("$tmp/nilimap" scan 127.0.0.1 --ports "$p_pg,$p_my" --banner --format html)
printf '%s\n' "$html_out" | grep -q "Nilimap Inventory Report"
printf '%s\n' "$html_out" | grep -q "st-open"
printf '%s\n' "$html_out" | grep -q "MySQL 8.4.3-nilimap"

ping_out=$("$tmp/nilimap" ping 127.0.0.1 "$p_my" --count 4 --interval 10 --timeout 1000)
printf '%s\n' "$ping_out" | grep -q "sent=4 received=4 loss=0% spark="
printf '%s\n' "$ping_out" | grep -q "jitter="

db_json=$("$tmp/nilimap" scan 127.0.0.1 -p "$p_pg,$p_my" --banner --open-only --format json)
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
by_p = {r["port"]: r for r in d["results"]}
p_pg, p_my = int(sys.argv[2]), int(sys.argv[3])
assert by_p[p_pg]["service"] == "postgres" and "TLS enabled" in by_p[p_pg]["banner"], by_p[p_pg]
assert by_p[p_my]["service"] == "mysql" and "MySQL 8.4.3-nilimap" in by_p[p_my]["banner"], by_p[p_my]
' "$db_json" "$p_pg" "$p_my"
kill "$dbpid" 2>/dev/null || true; wait "$dbpid" 2>/dev/null || true

# 15. Nmap-compatible XML output (--format xml), --rate token bucket, and DNS PTR/SRV dissection.
xml_out=$("$tmp/nilimap" scan 127.0.0.1 -p "$p_pg,$p_my" --rate 2000 --format xml)
python3 -c '
import sys, xml.etree.ElementTree as ET
root = ET.fromstring(sys.argv[1])
assert root.tag == "nmaprun" and root.attrib["scanner"] == "nilimap"
ports = root.findall(".//port")
assert len(ports) == 2, len(ports)
' "$xml_out"

python3 - "$tmp/dns2_port" <<'PY' &
import socket, struct, sys, threading, time
pfile = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
open(pfile, "w").write(f"{port}\n")
def encode_name(name):
    out = b""
    for lbl in name.split("."):
        b = lbl.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"
deadline = time.time() + 5
while time.time() < deadline:
    try:
        s.settimeout(0.5)
        data, addr = s.recvfrom(512)
        tid = data[:2]
        q_end = data.index(b"\x00", 12) + 5
        qtype = struct.unpack("!H", data[q_end-4:q_end-2])[0]
        header = tid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        question = data[12:q_end]
        if qtype == 12: # PTR
            rd = encode_name("host.nilimap.local")
        elif qtype == 33: # SRV
            rd = struct.pack("!HHH", 10, 5, 443) + encode_name("api.nilimap.local")
        else:
            rd = b"\x7f\x00\x00\x01"
        ans = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(rd)) + rd
        s.sendto(header + question + ans, addr)
    except Exception:
        pass
PY
d2pid=$!
tries=0
while [ ! -s "$tmp/dns2_port" ] && [ "$tries" -lt 100 ]; do sleep 0.05; tries=$((tries + 1)); done
d2port=$(cat "$tmp/dns2_port")
"$tmp/nilimap" dns-wire 127.0.0.1 1.0.0.127.in-addr.arpa --port "$d2port" --type PTR | grep -q "host.nilimap.local"
"$tmp/nilimap" dns-wire 127.0.0.1 _https._tcp.nilimap.local --port "$d2port" --type SRV | grep -q "10 5 443 api.nilimap.local"
kill "$d2pid" 2>/dev/null || true; wait "$d2pid" 2>/dev/null || true

# 16. HTTP security auditor (redirect chain, headers, cookie flags, security.txt, Grade A+).
python3 - "$tmp/audit_port" <<'PY' &
import http.server, sys, time
pfile = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/old":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
        elif self.path == "/final":
            body = b"<html><title>AuditOK</title></html>"
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Set-Cookie", "sid=abc; HttpOnly; Secure; SameSite=Lax")
            self.send_header("Server", "AkisAudit/1.0")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/.well-known/security.txt":
            body = b"Contact: mailto:sec@example.com\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
open(pfile, "w").write(f"{srv.server_address[1]}\n")
srv.timeout = 0.5
end = time.time() + 5
while time.time() < end:
    srv.handle_request()
PY
apid=$!
tries=0
while [ ! -s "$tmp/audit_port" ] && [ "$tries" -lt 100 ]; do sleep 0.05; tries=$((tries + 1)); done
aport=$(cat "$tmp/audit_port")
audit_out=$("$tmp/nilimap" audit "http://127.0.0.1:$aport/old" --timeout 2000)
printf '%s\n' "$audit_out" | grep -q "\[hop 0\] 302"
printf '%s\n' "$audit_out" | grep -q "\[hop 1\] 200"
printf '%s\n' "$audit_out" | grep -q "/.well-known/security.txt present"
printf '%s\n' "$audit_out" | grep -q "Grade: A+"
kill "$apid" 2>/dev/null || true; wait "$apid" 2>/dev/null || true

# 17. SMTP EHLO / STARTTLS capability probe check.
python3 - "$tmp/smtp_port" <<'PY' &
import socket, sys, time
pfile = sys.argv[1]
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(8)
open(pfile, "w").write(f"{s.getsockname()[1]}\n")
end = time.time() + 5
while time.time() < end:
    try:
        s.settimeout(0.5)
        c, _ = s.accept()
        c.sendall(b"220 mail.nilimap.local ESMTP Ready\r\n")
        c.settimeout(0.3)
        try:
            req = c.recv(256)
            if req.upper().startswith(b"EHLO"):
                c.sendall(b"250-mail.nilimap.local\r\n250-STARTTLS\r\n250 OK\r\n")
        except Exception:
            pass
        c.close()
    except Exception:
        pass
PY
smid=$!
tries=0
while [ ! -s "$tmp/smtp_port" ] && [ "$tries" -lt 100 ]; do sleep 0.05; tries=$((tries + 1)); done
smport=$(cat "$tmp/smtp_port")
smtp_json=$("$tmp/nilimap" scan 127.0.0.1 -p "$smport" --banner --open-only --format json)
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
r = d["results"][0]
assert r["service"] == "smtp" and "[STARTTLS]" in r["banner"], r
' "$smtp_json"
kill "$smid" 2>/dev/null || true; wait "$smid" 2>/dev/null || true

# 18. DNS TC=1 -> TCP fallback & MQTT 3.1.1 CONNACK probe checks.
python3 - "$tmp/tc_port" "$tmp/mqtt_port" <<'PY' &
import socket, struct, sys, threading, time
tc_file, mq_file = sys.argv[1], sys.argv[2]

udp_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_s.bind(("127.0.0.1", 0))
dn_port = udp_s.getsockname()[1]
tcp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_s.bind(("127.0.0.1", dn_port))
tcp_s.listen(4)

def serve_udp_tc():
    while True:
        try:
            data, addr = udp_s.recvfrom(512)
            tid = data[:2]
            q_end = data.index(b"\x00", 12) + 5
            # Flags 0x8380 => QR=1, TC=1 (truncated!), RA=1
            udp_s.sendto(tid + b"\x83\x80\x00\x01\x00\x00\x00\x00\x00\x00" + data[12:q_end], addr)
        except Exception:
            break

def serve_tcp_dns():
    while True:
        try:
            c, _ = tcp_s.accept()
            hdr = c.recv(2)
            mlen = struct.unpack("!H", hdr)[0]
            data = c.recv(mlen)
            tid = data[:2]
            q_end = data.index(b"\x00", 12) + 5
            txt = b"v=spf1 include:nilimap.local ~all"
            rd = bytes([len(txt)]) + txt
            ans = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 120, len(rd)) + rd
            reply = tid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + data[12:q_end] + ans
            c.sendall(struct.pack("!H", len(reply)) + reply)
            c.close()
        except Exception:
            break

mq_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
mq_s.bind(("127.0.0.1", 0))
mq_s.listen(8)
mq_port = mq_s.getsockname()[1]

def serve_mqtt():
    while True:
        try:
            c, _ = mq_s.accept()
            c.settimeout(0.4)
            try:
                pkt = c.recv(64)
                if len(pkt) >= 8 and pkt[0] == 0x10 and b"MQTT" in pkt:
                    c.sendall(b"\x20\x02\x00\x00")
            except Exception:
                pass
            c.close()
        except Exception:
            break

for fn in (serve_udp_tc, serve_tcp_dns, serve_mqtt):
    threading.Thread(target=fn, daemon=True).start()
open(tc_file, "w").write(f"{dn_port}\n")
open(mq_file, "w").write(f"{mq_port}\n")
time.sleep(6)
PY
tcpid=$!
tries=0
while [ ! -s "$tmp/mqtt_port" ] && [ "$tries" -lt 100 ]; do sleep 0.05; tries=$((tries + 1)); done
tcport=$(cat "$tmp/tc_port")
mqport=$(cat "$tmp/mqtt_port")

tc_out=$("$tmp/nilimap" dns-wire 127.0.0.1 nilimap.local --port "$tcport" --type TXT --timeout 2000)
printf '%s\n' "$tc_out" | grep -q "transport=tcp"
printf '%s\n' "$tc_out" | grep -q "v=spf1 include:nilimap.local"

mq_json=$("$tmp/nilimap" scan 127.0.0.1 -p "$mqport" --banner --open-only --format json)
python3 -c '
import json, sys
r = json.loads(sys.argv[1])["results"][0]
assert r["service"] == "mqtt" and "MQTT 3.1.1" in r["banner"], r
' "$mq_json"
kill "$tcpid" 2>/dev/null || true; wait "$tcpid" 2>/dev/null || true

kill "$bpid" "$hpid" "$upid" "$tpid" 2>/dev/null || true; wait "$bpid" 2>/dev/null || true
printf 'Nilimap full suite passed (204-port epoll, TLS SAN+SHA256+self-signed, SMTP STARTTLS, MQTT, HTTP audit A+, SSH, MySQL, PostgreSQL, DNS TCP fallback+PTR/SRV, 8 formats, rate limit, ping, cidr, diff, lab)\n'
