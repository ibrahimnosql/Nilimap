#!/bin/sh
# Real head-to-head accuracy (0 missed ports) & speed benchmark:
# Nilimap vs RustScan vs Nmap across 5,000 loopback ports (20001-25000) with 15 real listeners.
set -eu
nili=${1:-/home/ibrahim/opensource/nili/build/nili}
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/build/nilimap"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Spin up 15 real TCP listeners spread across 20001..25000.
EXPECTED="20001 20111 20333 20777 21000 21234 21555 22000 22444 22888 23111 23666 24001 24500 24999"

cat > "$tmp/multi_srv.nili" <<'EOF'
import std.net;
extern func sleep(secs: u32) -> u32;
func main() {
    ready_file = arg(1);
    mut listeners: Vec[net.TcpListener] = Vec.new();
    for i in 2..arg_count() {
        port = u16(parse_int(arg(i)).unwrap());
        l = net.tcp_listen("127.0.0.1", port).unwrap();
        listeners.push(l);
    }
    write_file(ready_file, "ready").unwrap();
    ikwid { sleep(u32(60)); }
    while let Some(l) = listeners.pop() {
        l.close();
    }
}
EOF

"$nili" build "$tmp/multi_srv.nili" -o "$tmp/multi_srv"
"$tmp/multi_srv" "$tmp/ready" $EXPECTED &
spid=$!
trap 'kill "$spid" 2>/dev/null || true; rm -rf "$tmp"' EXIT

for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    test -s "$tmp/ready" && break
    sleep 0.05
done
test -s "$tmp/ready"

python3 - "$bin" "$tmp" "$EXPECTED" <<'PY'
import re, shutil, subprocess, sys, time

nilimap, tmp, exp_str = sys.argv[1], sys.argv[2], sys.argv[3]
expected = sorted(int(p) for p in exp_str.split())
exp_set = set(expected)
RANGE = "20001-25000"
TOTAL = 5000

def run_bench(label, cmd, parse_fn):
    t0 = time.monotonic()
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    ms = int((time.monotonic() - t0) * 1000)
    found = parse_fn(res.stdout)
    missed = sorted(exp_set - found)
    extra = sorted(found - exp_set)
    rate = int((TOTAL * 1000) / max(1, ms))
    print(f"{label:<22} | {ms:>6} ms | {rate:>8} p/s | found {len(found & exp_set):>2}/{len(exp_set)} | missed={len(missed)} extra={len(extra)}")
    return res, found, missed, extra

def parse_nilimap_g(out):
    m = re.search(r'\[([0-9,]+)\]', out)
    return {int(x) for x in m.group(1).split(',') if x} if m else set()

def parse_rustscan_g(out):
    m = re.search(r'\[([0-9,]+)\]', out)
    return {int(x) for x in m.group(1).split(',') if x} if m else set()

def parse_nmap(out):
    return {int(m.group(1)) for m in re.finditer(r'^(\d+)/tcp\s+open', out, re.MULTILINE)}

print("=== Head-to-head 5,000-port loopback benchmark (127.0.0.1:20001-25000, 15 listeners) ===")
print(f"{'TOOL':<22} | {'TIME':>9} | {'THROUGHPUT':>12} | {'ACCURACY':<12} | {'DIFF'}")
print("-" * 82)

_, f_serial, m_serial, e_serial = run_bench(
    "nilimap (serial)",
    [nilimap, "scan", "-a", "127.0.0.1", "-r", RANGE, "-u", "4096", "-b", "2048", "-t", "250", "-g"],
    parse_nilimap_g,
)
assert not m_serial and not e_serial, f"Nilimap serial mismatch: missed={m_serial} extra={e_serial}"

_, f_rand, m_rand, e_rand = run_bench(
    "nilimap (random)",
    [nilimap, "scan", "-a", "127.0.0.1", "-r", RANGE, "-u", "4096", "-b", "2048", "-t", "250", "--scan-order", "random", "-g"],
    parse_nilimap_g,
)
assert not m_rand and not e_rand, f"Nilimap random mismatch: missed={m_rand} extra={e_rand}"

# Exclude check
res_ex = subprocess.run(
    [nilimap, "scan", "-a", "127.0.0.1", "-r", RANGE, "-e", "20001,24999", "-u", "4096", "-b", "2048", "-t", "250", "-g"],
    capture_output=True, text=True, check=True, timeout=60,
)
f_ex = parse_nilimap_g(res_ex.stdout)
assert f_ex == (exp_set - {20001, 24999}), f"Exclude mismatch: {sorted(f_ex)}"

# External -- handoff check (using echo via explicit binary name)
res_ho = subprocess.run(
    [nilimap, "scan", "-a", "127.0.0.1", "-p", "20001,21000,20002", "-t", "250", "--accessible", "--", "echo", "HO"],
    capture_output=True, text=True, check=True, timeout=30,
)
assert "20001,21000" in res_ho.stdout and "HO" in res_ho.stdout, res_ho.stdout

# Config file check
cfg_path = f"{tmp}/nilimap.cfg"
with open(cfg_path, "w") as fh:
    fh.write("batch_size=1024\ntimeout=250\nformat=rustscan\nopen_only=true\n")
res_cfg = subprocess.run(
    [nilimap, "scan", "-c", cfg_path, "-a", "127.0.0.1", "-p", "20001,21000,20002"],
    capture_output=True, text=True, check=True, timeout=30,
)
assert parse_nilimap_g(res_cfg.stdout) == {20001, 21000}, res_cfg.stdout

if shutil.which("rustscan"):
    run_bench(
        "rustscan",
        ["rustscan", "-a", "127.0.0.1", "-r", RANGE, "-b", "2048", "-t", "250", "-g"],
        parse_rustscan_g,
    )
if shutil.which("nmap"):
    run_bench(
        "nmap (-T4 -Pn -n)",
        ["nmap", "-Pn", "-n", "-T4", "-p", RANGE, "127.0.0.1"],
        parse_nmap,
    )
print("Accuracy check PASSED: 0 missed ports, 0 false positives (serial, random, exclude, config, handoff)")
PY

kill "$spid" 2>/dev/null || true
wait "$spid" 2>/dev/null || true
