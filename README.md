# hashspace-bench

**How fast do password-hash spaces fall?** A small, self-contained
benchmark that measures — on whatever machine runs it — how long
different password *structure classes* survive once their hashes leak.

It was written as the verification companion for a blog article about a
real incident in which an old, short, structured password turned up in
breach data even though it had never been reused. The lesson the numbers
tell: a password's practical strength is bounded not only by its own
entropy, but also by the hash function the *service* chose to store it
with — and for short structured passwords, that bound is minutes, not
years.

## What it does

1. **Space math.** Computes the exact combination count (and entropy in
   bits) for several structure classes:
   - 8 digits
   - 8 chars from 36 / 62 / 16 symbol sets
   - 8 chars with exactly 6 digits + 2 letters from a small letter set,
     letter positions random (the incident class, described generically),
     and the same shape with letters from a–z
   - 15 chars from 94 printable ASCII symbols (a modern generated
     password, for contrast)
2. **Rate measurement.** Measures real hash rates on the local machine:
   MD5, SHA-1 and SHA-256 via Python's `hashlib` (1 and 2 worker
   processes), and bcrypt at cost 10 via the optional `bcrypt` module.
3. **Exhaust-time table.** Combines (1) and (2) into full-exhaust times
   per structure × hash. The average time to find one *specific*
   password is half the full-exhaust time.
4. **Live demo.** Generates a random sample password of the
   "6 digits + 2 letters from a 6-letter set" class with `secrets`,
   MD5-hashes it, and brute-forces it with a structure-aware search
   (letter positions × letter pairs × digit range). Reports the actual
   candidates tested and wall time.

No real password is used anywhere, and no password from any incident is
included in this repository. The demo sample is generated fresh at run
time and printed in the results for auditability.

## Running it

```sh
python3 hashspace_bench.py            # full run (rates + demo)
python3 hashspace_bench.py --skip-demo
pip install bcrypt                    # optional: enables the bcrypt rate
```

Outputs, written next to the script (or to `--out-dir`):

- `results.md` — the report table
- `results.json` — machine-readable results
- `hashspace-bench.log` — syslog-style log with a `SUMMARY` line

CPU use is capped at 2 worker processes.

## Caveats — read the numbers correctly

- **Machine-dependent.** All rates are this machine's CPU rates, in
  Python. Re-run on your own hardware before quoting them.
- **Attackers are much faster.** These are CPU numbers from a general-
  purpose Python loop. Dedicated cracking rigs (e.g. hashcat on modern
  GPUs) reach orders of magnitude more MD5/SHA-1 hashes per second, and
  cracking farms parallelise across many machines. Treat every exhaust
  time printed here as an *upper* bound from the defender's point of
  view: the real-world time is shorter.
- **Salts do not rescue a small space.** A per-user salt defeats
  rainbow tables and shared precomputation, but a single targeted hash
  from a ~2^30–2^32 space is still exhausted quickly once the hash
  itself has leaked.
- **The fix is not a longer password alone.** A slow, memory-hard hash
  (bcrypt, scrypt, Argon2id) raises the attacker's cost enormously —
  and passkeys remove the shared secret entirely, leaving nothing to
  crack.

## License

MIT. See `LICENSE`.
