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
    if !lab.run_lab("http") { panic("HTTP lesson not found"); }
}
NILI
"$nili" build "$tmp/lesson.nili" -o "$tmp/lesson"
timeout 10 "$tmp/lesson" > "$tmp/wire.txt"
python3 - "$tmp/wire.txt" <<'PY'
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
PY
