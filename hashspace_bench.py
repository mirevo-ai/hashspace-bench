#!/usr/bin/env python3
"""hashspace-bench: how fast do password-hash spaces fall?

Measures, on the machine it runs on:

  * combination-space sizes for several password structure classes,
  * real hash rates for MD5 / SHA-1 / SHA-256 (via hashlib) and
    bcrypt (cost 10, via the optional ``bcrypt`` module),
  * full-exhaust time estimates for every structure x hash pair,
  * a live demo: brute-force a self-generated sample password of the
    "exactly 6 digits + 2 letters from a 6-letter set, random positions"
    structure class under MD5, using a structure-aware search.

No real password is used anywhere. The demo sample is generated with
``secrets`` at run time and printed in the results so the demo can be
audited. CPU use is capped at 2 worker processes.

Outputs (in --out-dir):
  * results.md    - human-readable Markdown report
  * results.json  - machine-readable results
  * hashspace-bench.log - syslog-style log (open-append-close per line),
                          ending with a SUMMARY line
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import secrets
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime
from itertools import combinations
from math import comb, log2
from pathlib import Path

# ---------------------------------------------------------------------------
# Logging (syslog style, open-append-close so the file can be rotated by mv)
# ---------------------------------------------------------------------------

_LOG_PATH: Path | None = None


def log(level: str, msg: str) -> None:
    ts = datetime.now().astimezone().isoformat(timespec="seconds")
    line = f"{ts} hashspace-bench[{os.getpid()}]: {level}: {msg}"
    print(line, flush=True)
    if _LOG_PATH is not None:
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


# ---------------------------------------------------------------------------
# Password structure classes (generic descriptions only)
# ---------------------------------------------------------------------------

STRUCTURES: list[tuple[str, str, int]] = [
    ("digits-8", "8 digits (0-9)", 10**8),
    ("alnum36-8", "8 chars from 36 symbols (a-z, 0-9)", 36**8),
    ("alnum62-8", "8 chars from 62 symbols (a-z, A-Z, 0-9)", 62**8),
    ("hex-8", "8 chars from 16 symbols (0-9, a-f)", 16**8),
    (
        "digits6+letters2-set6",
        "8 chars: exactly 6 digits + 2 letters from a 6-letter set, "
        "letter positions random",
        comb(8, 2) * 10**6 * 6**2,
    ),
    (
        "digits6+letters2-set26",
        "8 chars: exactly 6 digits + 2 letters from a-z, "
        "letter positions random",
        comb(8, 2) * 10**6 * 26**2,
    ),
    ("printable-15", "15 chars from 94 printable ASCII symbols", 94**15),
]

HASHLIB_ALGOS = ["md5", "sha1", "sha256"]
BENCH_INPUT = b"hashspace-bench"


# ---------------------------------------------------------------------------
# Rate measurement
# ---------------------------------------------------------------------------


def _hash_worker(args: tuple[str, float]) -> tuple[int, float]:
    """Count hashes produced in `duration` seconds (runs in a subprocess)."""
    name, duration = args
    new = hashlib.new
    data = BENCH_INPUT
    # Warm up briefly so interpreter/JIT effects do not dominate.
    warm_end = time.perf_counter() + 0.2
    while time.perf_counter() < warm_end:
        new(name, data).digest()
    start = time.perf_counter()
    end = start + duration
    n = 0
    while True:
        for _ in range(2000):
            new(name, data).digest()
        n += 2000
        if time.perf_counter() >= end:
            break
    return n, time.perf_counter() - start


def bench_hashlib(name: str, duration: float, workers: int) -> float:
    """Return hashes/second for a hashlib algorithm using `workers` processes."""
    if workers == 1:
        n, elapsed = _hash_worker((name, duration))
        return n / elapsed
    with ProcessPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_hash_worker, [(name, duration)] * workers))
    total_n = sum(n for n, _ in results)
    elapsed = max(e for _, e in results)
    return total_n / elapsed


def bench_bcrypt(cost: int, window: float = 8.0) -> float | None:
    """Return bcrypt hashes/second at the given cost, or None if unavailable."""
    try:
        import bcrypt
    except ImportError:
        return None
    salt = bcrypt.gensalt(rounds=cost)
    bcrypt.hashpw(BENCH_INPUT, salt)  # warm up
    n = 0
    start = time.perf_counter()
    while time.perf_counter() - start < window and n < 64:
        bcrypt.hashpw(BENCH_INPUT, salt)
        n += 1
    elapsed = time.perf_counter() - start
    return n / elapsed if elapsed > 0 else None


# ---------------------------------------------------------------------------
# Demo crack: structure-aware brute force of a self-generated sample (MD5)
# ---------------------------------------------------------------------------

LETTER_SET = "abcdef"
_DIGITS: list[bytes] | None = None


def _digit_strings() -> list[bytes]:
    global _DIGITS
    if _DIGITS is None:
        _DIGITS = [b"%06d" % i for i in range(1_000_000)]
    return _DIGITS


def gen_sample() -> str:
    """Generate a random sample of the digits6+letters2-set6 class."""
    rng = secrets.SystemRandom()
    letter_pos = sorted(rng.sample(range(8), 2))
    chars: list[str] = []
    for i in range(8):
        if i in letter_pos:
            chars.append(rng.choice(LETTER_SET))
        else:
            chars.append(str(rng.randrange(10)))
    return "".join(chars)


def _crack_unit(args: tuple[int, int, bytes, bytes, bytes]) -> tuple[bytes | None, int]:
    """Search one (letter positions x letter pair) unit = 10^6 candidates."""
    p1, p2, l1, l2, target = args
    digits = _digit_strings()
    md5 = hashlib.md5
    # Digit-string slice boundaries: digit slots before p1 = p1,
    # digit slots before p2 = p2 - 1 (one letter sits before it).
    a, b = p1, p2 - 1
    for ds in digits:
        cand = ds[:a] + l1 + ds[a:b] + l2 + ds[b:]
        if md5(cand).digest() == target:
            return cand, digits.index(ds) + 1
    return None, 1_000_000


def demo_crack(workers: int, sample: str | None = None) -> dict:
    """Brute-force an MD5 hash of a sample of the incident structure class.

    Returns a dict with the sample, attempts counted over completed work
    units (a lower bound once the search stops early), wall time, and the
    effective candidates/second.
    """
    if sample is None:
        sample = gen_sample()
    target = hashlib.md5(sample.encode()).digest()
    units: list[tuple[int, int, bytes, bytes, bytes]] = []
    for p1, p2 in combinations(range(8), 2):
        for l1 in LETTER_SET:
            for l2 in LETTER_SET:
                units.append((p1, p2, l1.encode(), l2.encode(), target))
    # Shuffle so the target's unit is uniformly distributed in the order.
    rng = secrets.SystemRandom()
    rng.shuffle(units)

    attempts = 0
    found: bytes | None = None
    start = time.perf_counter()
    ex = ProcessPoolExecutor(max_workers=workers)
    try:
        futures = [ex.submit(_crack_unit, u) for u in units]
        for fut in as_completed(futures):
            cand, n = fut.result()
            attempts += n
            if cand is not None:
                found = cand
                break
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    elapsed = time.perf_counter() - start
    return {
        "sample": sample,
        "md5": target.hex(),
        "found": found.decode() if found else None,
        "success": found is not None and found.decode() == sample,
        "attempts_completed_units": attempts,
        "seconds": round(elapsed, 2),
        "candidates_per_second": round(attempts / elapsed) if elapsed > 0 else 0,
        "workers": workers,
    }


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def human_time(sec: float) -> str:
    if sec < 1:
        return f"{sec * 1000:.0f} ms"
    if sec < 60:
        return f"{sec:.1f} s"
    if sec < 3600:
        return f"{sec / 60:.1f} min"
    if sec < 86400:
        return f"{sec / 3600:.1f} h"
    if sec < 365.25 * 86400:
        return f"{sec / 86400:.1f} days"
    years = sec / (365.25 * 86400)
    if years < 10_000:
        return f"{years:,.1f} years"
    return f"{years:.2e} years"


def machine_info() -> dict:
    cpu = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {
        "platform": platform.platform(),
        "cpu": cpu,
        "logical_cpus": os.cpu_count(),
        "python": platform.python_version(),
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    global _LOG_PATH
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", default=str(Path(__file__).resolve().parent),
                    help="where results.md / results.json / log are written")
    ap.add_argument("--bench-seconds", type=float, default=3.0,
                    help="measurement window per hash rate (default 3)")
    ap.add_argument("--bcrypt-cost", type=int, default=10)
    ap.add_argument("--demo-workers", type=int, default=2,
                    help="demo crack worker processes (1-2, default 2)")
    ap.add_argument("--skip-demo", action="store_true")
    ap.add_argument("--demo-sample", default=None,
                    help="testing hook: use this sample instead of a random one")
    args = ap.parse_args()

    workers_cap = max(1, min(2, args.demo_workers))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    _LOG_PATH = out_dir / "hashspace-bench.log"

    info = machine_info()
    log("INFO", f"start cpu={info['cpu']} logical_cpus={info['logical_cpus']} "
                f"python={info['python']} platform={info['platform']}")

    # --- hash rates -------------------------------------------------------
    rates: dict[str, dict] = {}
    for name in HASHLIB_ALGOS:
        for w in (1, 2):
            rate = bench_hashlib(name, args.bench_seconds, w)
            rates[f"{name}@{w}w"] = {"hash": name, "workers": w, "hps": round(rate)}
            log("INFO", f"rate hash={name} workers={w} hps={rate:,.0f}")
    bc = bench_bcrypt(args.bcrypt_cost)
    if bc is None:
        rates[f"bcrypt@{args.bcrypt_cost}"] = {"hash": "bcrypt", "cost": args.bcrypt_cost,
                                               "workers": 1, "hps": None}
        log("WARN", "bcrypt module unavailable; bcrypt rate not measured")
    else:
        rates[f"bcrypt@{args.bcrypt_cost}"] = {"hash": "bcrypt", "cost": args.bcrypt_cost,
                                               "workers": 1, "hps": round(bc)}
        log("INFO", f"rate hash=bcrypt cost={args.bcrypt_cost} workers=1 hps={bc:,.1f}")

    # Rates used for the exhaust table: best measured per hash (2 workers for
    # hashlib family, 1 worker for bcrypt, which is CPU-bound per call).
    table_rates: dict[str, float | None] = {}
    for name in HASHLIB_ALGOS:
        table_rates[name] = rates[f"{name}@2w"]["hps"]
    table_rates[f"bcrypt(cost={args.bcrypt_cost})"] = rates[f"bcrypt@{args.bcrypt_cost}"]["hps"]

    # --- demo crack ---------------------------------------------------------
    demo = None
    if not args.skip_demo:
        log("INFO", f"demo start workers={workers_cap}")
        demo = demo_crack(workers_cap, sample=args.demo_sample)
        log("INFO", f"demo done success={demo['success']} attempts>={demo['attempts_completed_units']} "
                    f"seconds={demo['seconds']} cps={demo['candidates_per_second']}")

    # --- results ------------------------------------------------------------
    results = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "machine": info,
        "rates": rates,
        "table_rates": {k: v for k, v in table_rates.items()},
        "structures": [
            {"id": sid, "description": desc, "combinations": size,
             "entropy_bits": round(log2(size), 1)}
            for sid, desc, size in STRUCTURES
        ],
        "demo": demo,
    }
    (out_dir / "results.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    md: list[str] = []
    md.append("# hashspace-bench results")
    md.append("")
    md.append(f"- Date: {results['generated_at']}")
    md.append(f"- Machine: {info['cpu']} (logical CPUs: {info['logical_cpus']}), "
              f"Python {info['python']}, {info['platform']}")
    md.append("- Method: hashlib rates measured in-process; worker count as noted. "
              "Exhaust times use the best measured rate per hash "
              "(2 workers for MD5/SHA-1/SHA-256, 1 worker for bcrypt). "
              "Average time to find one specific password is half the full-exhaust time.")
    md.append("")
    md.append("## Measured hash rates")
    md.append("")
    md.append("| Hash | Workers | Hashes/s |")
    md.append("|---|---:|---:|")
    for key, r in rates.items():
        label = f"bcrypt (cost {r['cost']})" if r["hash"] == "bcrypt" else r["hash"].upper().replace("SHA", "SHA-")
        hps = f"{r['hps']:,}" if r["hps"] is not None else "not measured (module unavailable)"
        md.append(f"| {label} | {r['workers']} | {hps} |")
    md.append("")
    md.append("## Password structure spaces")
    md.append("")
    md.append("| Structure | Combinations | Entropy |")
    md.append("|---|---:|---:|")
    for s in results["structures"]:
        md.append(f"| {s['description']} | {s['combinations']:,} | {s['entropy_bits']} bits |")
    md.append("")
    md.append("## Full-exhaust time at the measured rates (average = half of this)")
    md.append("")
    headers = list(table_rates.keys())
    md.append("| Structure | " + " | ".join(
        h if h.startswith("bcrypt") else h.upper().replace("SHA", "SHA-") for h in headers) + " |")
    md.append("|---|" + "---:|" * len(headers))
    for sid, desc, size in STRUCTURES:
        cells = []
        for h in headers:
            rate = table_rates[h]
            cells.append(human_time(size / rate) if rate else "n/a")
        md.append(f"| {desc} | " + " | ".join(cells) + " |")
    md.append("")
    if demo is not None:
        md.append("## Demo: structure-aware MD5 brute force (self-generated sample)")
        md.append("")
        md.append(f"- Sample password: `{demo['sample']}` (generated by this tool, not a real password)")
        md.append(f"- MD5: `{demo['md5']}`")
        md.append(f"- Found: `{demo['found']}` (match: {demo['success']})")
        md.append(f"- Candidates tested (completed work units): >= {demo['attempts_completed_units']:,}")
        md.append(f"- Wall time: {demo['seconds']} s with {demo['workers']} worker(s) "
                  f"(effective >= {demo['candidates_per_second']:,} candidates/s)")
        md.append("")
    (out_dir / "results.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    demo_part = (f"demo_success={demo['success']} demo_seconds={demo['seconds']} "
                 f"demo_attempts>={demo['attempts_completed_units']}" if demo else "demo=skipped")
    log("INFO", f"SUMMARY structures={len(STRUCTURES)} hashes_measured="
                f"{sum(1 for r in rates.values() if r['hps'] is not None)}/{len(rates)} "
                f"{demo_part} results_md={out_dir / 'results.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
