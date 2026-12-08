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

---

# hashspace-bench（日本語）

**パスワードのハッシュが漏れたら、その空間は何分で落ちるか。** 構造のあるパスワードについて、組み合わせの総数と実測のハッシュ計算速度から、全探索にかかる時間を測る小さなベンチマークツールです。実行したマシンの実測値で計算します。

もともとは、使い回しをしていない古いパスワードが漏洩データに載っていた、という実体験の記事の検証用に作りました。数字が示す教訓は単純で、パスワードの実効強度は本人のエントロピーだけでなく、サービス側が選んだハッシュ関数にも縛られます。短くて構造のあるパスワードでは、その上限は「年」ではなく「分」です。

## 何をするか

1. **空間の計算**： 構造クラスごとに組み合わせ数とエントロピー（ビット）を正確に数えます
   - 数字8桁
   - 36種／62種／16種の文字集合から8文字
   - 数字6つ＋英字2つ（英字は小さな文字集合から、位置はランダム）という型と、英字を a–z に広げた同型
   - 94種の印字可能 ASCII から15文字（生成ツールで作る現代的なパスワード、対照用）
2. **速度の実測**： 実行マシンでの実測レートを測ります。MD5／SHA-1／SHA-256 は Python の `hashlib`（1ワーカー／2ワーカー）、bcrypt は cost 10 で任意モジュールを使って実測します
3. **全探索時間の表**： 1と2を組み合わせて、構造×ハッシュ形式ごとの全探索時間を示します。特定の1件を当てる平均時間は、この半分です
4. **実解読デモ**： 「数字6つ＋英字2つ」の型のサンプルパスワードを `secrets` で生成し、MD5 ハッシュを構造化探索（英字の位置×英字の組×数字の全範囲）で実際に割ります。試行候補数と実時間を報告します

実在のパスワードは一切使っていません。事件のパスワードも含まれていません。デモのサンプルは実行のたびに乱数で生成され、検証できるよう結果に印字されます。

## 実行方法

```sh
python3 hashspace_bench.py            # フル実行（速度計測＋デモ）
python3 hashspace_bench.py --skip-demo
pip install bcrypt                    # 任意： bcrypt の計測を有効化
```

出力はスクリプトと同じ場所（または `--out-dir` で指定した先）に書かれます。

- `results.md` — 結果の表
- `results.json` — 機械可読の結果
- `hashspace-bench.log` — syslog 形式のログ（`SUMMARY` 行付き）

CPU 使用は最大2ワーカーに制限しています。

## 注意 ― 数字の読み方

- **マシン依存です**： レートはすべて、そのマシンの CPU で Python を使った実測値です。引用する前に自分の環境で回し直してください
- **攻撃者はずっと速いです**： ここにあるのは汎用 Python ループの CPU の数字です。hashcat と GPU を使う専用環境は MD5／SHA-1 で桁違いの速度を出し、複数マシンでの並列化も効きます。この表の全探索時間は防御側から見た上限（これより速く割れることはあっても、遅くなることはない）として読んでください
- **ソルトは小さい空間を救いません**： 利用者ごとのソルトはレインボーテーブルと一括事前計算を防ぎますが、2^30〜2^32 程度の空間のハッシュが1件漏れれば、個別の総当たりはすぐに終わります
- **対策は「長いパスワード」だけではありません**： bcrypt、scrypt、Argon2id のような遅いハッシュは攻撃コストを桁で引き上げます。そしてパスキーは共有秘密そのものを無くすので、割る対象自体が存在しません

## ライセンス

MIT。`LICENSE` を参照してください。
