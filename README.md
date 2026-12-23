# San3 Insani (صنع إنساني) — SAST Engine

> A native C++ static application security testing (SAST) engine with
> **Arabic-first executive reporting**, built for Saudi engineering teams
> who need security results that both developers and management can act on.

Most scanners report in English, for developers only. San3 Insani is my
answer to a gap I kept seeing: the people who approve fixing security
issues often read the report in Arabic and think in business risk, not
CWE numbers. So this engine pairs a fast, dependency-free C++ scanner
with a bilingual (Arabic/English) executive report that explains what
each finding means for the business — including a PDPL-aware privacy
note for code that handles personal data.

It complements my [Sovereign Sentinel AI](https://github.com/Alaaaa88/sovereign-sentinel-ai)
scanner: Sentinel is the Python/CI tool with SARIF output; San3 Insani
is the native C++ engine focused on C/C++ call sites and Arabic
executive reporting.

## What it detects

Dangerous C/C++ call sites, matched on word boundaries (so
`<filesystem>` never triggers `system`, and `strcpy_s` is not flagged),
with comments and string literals excluded from matching:

| Rule | Severity | CWE | Why it matters |
|---|---|---|---|
| `gets` | critical | CWE-242 | Reads with no length limit; cannot be used safely |
| `strcpy` | high | CWE-120 | Copies without checking destination size |
| `strcat` | high | CWE-120 | Appends without checking remaining capacity |
| `sprintf` | high | CWE-120 | Formatted write with no size limit |
| `system` | high | CWE-78 | Shell command execution → command injection |
| `popen` | high | CWE-78 | Shell command execution → command injection |
| `memcpy` | medium | CWE-120 | Length not visibly bounded |
| `scanf` | medium | CWE-120 | `%s` without field width overflows buffers |

Every finding carries file, line, column, the offending snippet, a
bilingual explanation, and a concrete fix.

## Build

Requires a C++17 compiler. No external dependencies.

```bash
g++ -std=c++17 -O2 -Wall -Wextra san3_insani_sast.cpp -o san3_sast
```

## Usage

```bash
./san3_sast [target] [options]
```

- `target` — file or directory to scan recursively (default: `.`).
  Skips `.git`, `build`, `node_modules`, binaries, and files over 2 MB.
- `--format text|json|html|both` — report format (default `text`).
  `both` writes `<prefix>.json` and `<prefix>.html`.
- `--output <path>` — write the report to a file instead of stdout.
- `--fail-on low|medium|high|critical` — severity threshold for exit 1
  (default `low`, i.e. any finding fails).
- `--exclude <substring>` — skip paths containing the substring
  (repeatable).
- `--help`, `--version`.

Exit codes: `0` clean or below threshold · `1` findings at/above
threshold · `2` usage or I/O error (including a nonexistent target).

Suppress a reviewed line with a trailing comment:

```cpp
strcpy(dst, src);  // san3: ignore strcpy
```

### Example

Real output from scanning the bundled vulnerable samples:

```text
$ ./san3_sast samples/vulnerable
===================================================
  SAN3 INSANI (صنع إنساني) — تقرير التدقيق الأمني
===================================================
Target / الهدف: samples/vulnerable
Files scanned / ملفات مفحوصة: 1  Skipped / متخطاة: 0

[high] strcpy (CWE-120) samples/vulnerable/unsafe_examples.cpp:11:5
    strcpy(buffer, input);  // no bound check
    strcpy copies without checking the destination size.
    Fix / الإصلاح: Use std::string, or strncpy/snprintf with an explicit bound and guaranteed NUL termination.
[critical] gets (CWE-242) samples/vulnerable/unsafe_examples.cpp:26:5
    gets(buffer);  // cannot be used safely
    gets reads a line with no length limit at all; it cannot be used safely.
    Fix / الإصلاح: Use fgets(buffer, sizeof(buffer), stdin) or std::getline.
...
Findings / النتائج: 8 (critical/حرجة 1, high/عالية 5, medium/متوسطة 2, low/منخفضة 0)
$ echo $?
1
```

The HTML report (`--format html` or `both`) is an Arabic-first RTL
executive dashboard: severity counts, a business-risk summary, the
findings table with Arabic explanations and fixes, and a PDPL privacy
note. The JSON report is machine-readable for CI pipelines.

## Tests & CI

```bash
bash tests/run_tests.sh ./san3_sast
```

The suite verifies: all 8 rules fire on `samples/vulnerable`, zero
findings on `samples/safe` (including `<filesystem>`, comments, and
string literals), valid JSON, exit codes 0/1/2, `--fail-on` thresholds,
suppression comments, Arabic RTL HTML output, and a clean self-scan of
this repository. GitHub Actions builds with `-Wall -Wextra -Werror`,
runs the tests, and self-scans on every push and pull request.

## Performance

Measured on the author's machine with the scanner's own timer: scanning
this repository (excluding `samples/`) completes in roughly 20 ms.
That is a small corpus; treat it as a sanity check, not a benchmark
claim. The engine is single-threaded, standard-library only, and does
one regex pass per rule per line.

## Limitations

Honest scope, so you can judge where this fits:

- **Pattern-based, not dataflow.** It flags risky call sites; it does
  not track whether input actually reaches them, and it cannot prove a
  `memcpy` length is safe. Findings need human review.
- No macro expansion, no cross-file analysis, no taint tracking.
- Comment/string stripping is a lightweight lexer, not a full C++
  parser; exotic raw strings or digraphs may confuse it.
- Eight rules today. It is a fast first pass to run before deeper
  analysis, not a replacement for it.

## Roadmap

- More rules (e.g. `alloca`, `strtok`, unsafe `rand` for security use)
- SARIF output for GitHub code scanning
- Configurable rule severities via a small config file

## License

MIT — see [LICENSE](LICENSE). Built by Alaa Aljohani (آلاء الجهني),
Medina, Saudi Arabia.
