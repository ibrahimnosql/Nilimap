#!/bin/sh
set -eu
nili=${1:-${NILI:-nili}}
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Link only the educational lab, not the scanner or its probes.
mkdir "$tmp/src"
cp "$root/src/lab.nili" "$tmp/src/lab.nili"
cat > "$tmp/lesson.nili" <<'NILI'
import src.lab;
func main() {
    if !lab.run_lab(arg(1)) { panic("lab lesson not found"); }
}
NILI
"$nili" build "$tmp/lesson.nili" -o "$tmp/lesson"
timeout 10 "$tmp/lesson" tcp > "$tmp/tcp.txt"
timeout 10 "$tmp/lesson" http > "$tmp/wire.txt"
timeout 10 "$tmp/lesson" ws > "$tmp/ws.txt"
timeout 10 "$tmp/lesson" udp > "$tmp/udp.txt"
python3 - "$tmp/wire.txt" "$tmp/tcp.txt" "$tmp/ws.txt" "$tmp/udp.txt" <<'PY'
from pathlib import Path
import re
import sys

output = Path(sys.argv[1]).read_bytes()
trace, sep, printed = output.partition(b'5. [client] actual response:\n')
assert sep and printed.endswith(b'\n'), output
# print adds one LF after the response bytes.
wire = printed[:-1]
summary = re.search(rb'\[client\] <- (\d+) wire bytes across (\d+) reads, then EOF', trace)
assert summary, trace
size, reads = map(int, summary.groups())
assert size == len(wire) and reads >= (size + 4) // 5 and reads > 1, (size, reads, wire)
head, delimiter, chunks = wire.partition(b'\r\n\r\n')
assert delimiter and head.split(b'\r\n', 1)[0] == b'HTTP/1.1 200 OK', wire
assert head.lower().split(b'\r\n').count(b'transfer-encoding: chunked') == 1, head
assert chunks == b'6\r\nhello-\r\n7\r\nchunked\r\n0\r\n\r\n', chunks
print('Nilimap HTTP lab: real chunked response reassembled across short TCP reads')

trace = Path(sys.argv[2]).read_text()
request = re.search(r'\[server\] "request" across (\d+) reads, then EOF', trace)
reply = re.search(r'\[client\] "reply" across (\d+) reads, then EOF', trace)
sent = '[server] SEND 5 bytes after receiving EOF'
assert request and reply and int(request[1]) >= 3 and int(reply[1]) >= 2, trace
assert trace.index('[client] SHUT_WR') < request.start() < trace.index(sent) < trace.index('[server] SHUT_WR') < reply.start(), trace
print('Nilimap TCP lab: short reads and reply after client half-close')

ws = Path(sys.argv[3]).read_bytes()
before_upgrade, marker, transcript = ws.partition(b'2. [client] <- actual upgrade response:\n')
assert marker and b'1. [client] -> HTTP Upgrade request' in before_upgrade, ws
head, delimiter, exchange = transcript.partition(b'\r\n\r\n')
assert delimiter, transcript
status, *headers = head.split(b'\r\n')
assert status == b'HTTP/1.1 101 Switching Protocols', status
assert headers.count(b'Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=') == 1, headers
assert b'Upgrade: websocket' in headers and b'Connection: Upgrade' in headers, headers
assert exchange.strip().splitlines() == [
    b'3. [server] <- Text "ws-lab-ok"',
    b'4. [client] <- Pong "ping"',
    b'5. [client] <- Text "ws-lab-ok"',
    b'6. [client] -> Close 1000',
    b'7. [client] <- Close 1000',
], exchange
print('Nilimap WebSocket lab: real 101 upgrade, echo, Pong and closing handshake')

udp = Path(sys.argv[4]).read_text()
bound = re.search(r'\[A\] BIND (127\.0\.0\.1:\d+) \| \[B\] BIND (127\.0\.0\.1:\d+)', udp)
assert bound and bound[1] != bound[2], udp
sender = bound[1]
assert udp.splitlines()[2:] == [
    '2. [A] SENDTO 6, 0, 6 bytes in separate datagrams',
    f'3. [B] short RECVFROM 3 bytes from {sender}: "abc"',
    f'4. [B] RECVFROM 0 bytes from {sender} (empty datagram, not EOF)',
    f'5. [B] next RECVFROM 6 bytes from {sender}: "second"',
], udp
print('Nilimap UDP lab: a truncated datagram does not consume the empty or following datagram')
PY
