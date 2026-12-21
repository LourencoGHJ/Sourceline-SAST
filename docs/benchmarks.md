# Benchmarks

Measured with `python tools/benchmark.py` on 2026-12-21, Python 3.12.3,
Sourceline 0.2.0, on a 4-CPU Linux VM. Numbers are wall time for a full
scan including cross-file resolution; rerun the script on your hardware
before quoting them.

| Corpus | Files | Lines | jobs=1 | jobs=4 | Findings | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| stdlib `http`+`email`+`json`+`xml` | 61 | 26,142 | 2.80s | 1.95s | 0 | 0 |
| Sourceline package (self-scan) | 10 | 3,179 | 0.83s | 0.72s | 0 | 0 |
| Flask/Django test fixtures | 4 | 144 | 0.03s | 0.02s | 9 | 0 |

Fixture findings by rule: `SL-SQL-001` ×3, `SL-XSS-001` ×2,
`SL-SSRF-001` ×2, `SL-CMD-001` ×1, `SL-DESER-001` ×1 — the nine
deliberate vulnerabilities in the vulnerable fixtures; the safe
fixtures contribute none.

## Reading these numbers honestly

- Throughput is roughly 9–13k lines/second single-threaded on this VM.
  Cross-file analysis re-analyses callees per entry file, which is why
  the small self-scan is not proportionally faster; the incremental
  cache (`--cache`) is the intended answer for repeated CI runs, and
  `--changed` for pull requests.
- Zero findings on the stdlib corpora means no taint path from the
  recognised sources reached a sink there. It is not a claim that the
  standard library is vulnerability-free, and wider stdlib scans do
  report findings in CLI tools that deliberately use `sys.argv` paths
  (see [testing.md](testing.md)).
- No precision/recall is claimed. That requires a labelled ground-truth
  corpus, which this project does not yet have.
- Bandit was not installed on the benchmark machine, so no comparison
  was run. `tools/benchmark.py` runs Bandit on the same corpora and
  reports counts side by side when it is available; counts alone do
  not establish which tool is more accurate, because the rule sets
  differ.
