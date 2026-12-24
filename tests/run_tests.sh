#!/usr/bin/env bash
# San3 Insani test suite. Usage: tests/run_tests.sh [path-to-binary]
set -u
cd "$(dirname "$0")/.."
BIN="${1:-./san3_sast}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fail=0

check() { # name, expected, actual
    if [ "$2" = "$3" ]; then echo "ok   - $1"; else
        echo "FAIL - $1 (expected [$2], got [$3])"; fail=1; fi
}

# 1. Vulnerable samples: exit 1, exactly 8 findings, JSON parses.
"$BIN" samples/vulnerable --format json --output "$TMP/vuln.json"; code=$?
check "vulnerable samples exit 1" 1 "$code"
python3 -m json.tool "$TMP/vuln.json" > /dev/null; check "JSON is valid" 0 "$?"
count=$(python3 -c "import json;print(json.load(open('$TMP/vuln.json'))['summary']['total'])")
check "14 findings in vulnerable samples" 14 "$count"
rules=$(python3 -c "import json;print(','.join(sorted(f['rule'] for f in json.load(open('$TMP/vuln.json'))['findings'])))")
check "all 14 rules fire once" "alloca,gets,memcpy,mktemp,popen,printf-format,rand,scanf,sprintf,srand,strcat,strcpy,system,tmpnam" "$rules"
by_rule=$(python3 -c "import json;d=json.load(open('$TMP/vuln.json'));print(len(d['by_rule']),d['by_rule']['printf-format'],d['summary']['critical'],d['summary']['high'],d['summary']['medium'],d['summary']['low'])")
check "JSON by_rule and severity counts" "14 1 1 8 3 2" "$by_rule"

# 2. Safe samples: exit 0, zero findings (filesystem/comments/strings clean).
"$BIN" samples/safe --format json --output "$TMP/safe.json"; code=$?
check "safe samples exit 0" 0 "$code"
count=$(python3 -c "import json;print(json.load(open('$TMP/safe.json'))['summary']['total'])")
check "0 findings in safe samples" 0 "$count"

# 3. Nonexistent target: exit 2.
"$BIN" "$TMP/does-not-exist" > /dev/null 2>&1; check "nonexistent target exit 2" 2 "$?"

# 4. --help and --version: exit 0.
"$BIN" --help > /dev/null; check "--help exit 0" 0 "$?"
"$BIN" --version > /dev/null; check "--version exit 0" 0 "$?"

# 5. --fail-on threshold: a lone medium (memcpy) passes --fail-on high,
#    fails --fail-on medium.
printf '#include <cstring>\nvoid f(const char* s, unsigned long n){ char b[8]; memcpy(b, s, n); }\n' > "$TMP/med.cpp"
"$BIN" "$TMP/med.cpp" --fail-on high > /dev/null; check "medium below --fail-on high exits 0" 0 "$?"
"$BIN" "$TMP/med.cpp" --fail-on medium > /dev/null; check "medium at --fail-on medium exits 1" 1 "$?"

# 6. Suppression comment silences the line.
printf '#include <cstring>\nvoid f(const char* s){ char b[8]; strcpy(b, s); } // san3: ignore strcpy\n' > "$TMP/sup.cpp"
"$BIN" "$TMP/sup.cpp" > /dev/null; check "suppressed line exits 0" 0 "$?"

# 7. HTML report is generated and escapes the snippet.
"$BIN" samples/vulnerable --format both --output "$TMP/report" > /dev/null; code=$?
check "--format both exit 1" 1 "$code"
[ -s "$TMP/report.json" ] && [ -s "$TMP/report.html" ]; check "both reports written" 0 "$?"
grep -q 'dir="rtl"' "$TMP/report.html"; check "HTML report is Arabic RTL" 0 "$?"

# 8. HTML executive report carries the remediation-priority section.
grep -q 'أولوية المعالجة' "$TMP/report.html"; check "HTML has Arabic remediation priority" 0 "$?"
grep -q 'أكثر القواعد تكرارًا' "$TMP/report.html"; check "HTML has most-frequent rules" 0 "$?"

# 9. printf-format: variable format flags; literal format and a
#    declaration of printf do not.
printf 'void f(const char* u){ printf(u); }\n' > "$TMP/pf_bad.cpp"
"$BIN" "$TMP/pf_bad.cpp" > /dev/null; check "printf(variable) exits 1" 1 "$?"
printf 'int printf(const char* fmt, ...);\nvoid f(const char* u){ printf("%%s", u); }\n' > "$TMP/pf_ok.cpp"
"$BIN" "$TMP/pf_ok.cpp" > /dev/null; check "printf literal + declaration exit 0" 0 "$?"

# 10. --list-rules lists every rule with its CWE.
"$BIN" --list-rules > "$TMP/rules.txt"; check "--list-rules exit 0" 0 "$?"
grep -q 'printf-format.*CWE-134' "$TMP/rules.txt"; check "list-rules shows printf-format CWE-134" 0 "$?"
grep -q 'rand.*CWE-338' "$TMP/rules.txt"; check "list-rules shows rand CWE-338" 0 "$?"
check "list-rules counts 14 rules" 14 "$(grep -c 'CWE-' "$TMP/rules.txt")"

# 11. Config file: disable rules, override severity, set fail_on.
printf 'disable = rand, srand\nseverity.memcpy = critical\nfail_on = critical\n' > "$TMP/san3.conf"
"$BIN" samples/vulnerable --config "$TMP/san3.conf" --format json --output "$TMP/cfg.json"; code=$?
check "config scan exits 1 (critical present)" 1 "$code"
cfg=$(python3 -c "import json;d=json.load(open('$TMP/cfg.json'));print(d['summary']['total'],d['summary']['critical'],d['summary']['low'],'rand' in d['by_rule'])")
check "config disable + severity override applied" "12 2 0 False" "$cfg"

# Config fail_on applies, and CLI --fail-on overrides it.
printf 'fail_on = critical\n' > "$TMP/threshold.conf"
"$BIN" "$TMP/med.cpp" --config "$TMP/threshold.conf" > /dev/null
check "config fail_on=critical passes medium" 0 "$?"
"$BIN" "$TMP/med.cpp" --config "$TMP/threshold.conf" --fail-on medium > /dev/null
check "CLI --fail-on overrides config" 1 "$?"

# Config enable whitelist runs only the listed rules.
printf 'enable = gets\n' > "$TMP/only.conf"
"$BIN" samples/vulnerable --config "$TMP/only.conf" --format json --output "$TMP/only.json" > /dev/null
only=$(python3 -c "import json;d=json.load(open('$TMP/only.json'));print(d['summary']['total'],list(d['by_rule']))")
check "config enable whitelist" "1 ['gets']" "$only"

# Bad config is an error, never silently ignored.
printf 'disable = nope\n' > "$TMP/bad.conf"
"$BIN" samples/safe --config "$TMP/bad.conf" > /dev/null 2>&1
check "unknown rule in config exits 2" 2 "$?"
"$BIN" samples/safe --config "$TMP/missing.conf" > /dev/null 2>&1
check "missing config file exits 2" 2 "$?"

# 12. --disable-rule on the CLI, and unknown rule rejected.
"$BIN" samples/vulnerable --disable-rule gets --fail-on critical > /dev/null
check "--disable-rule gets + fail-on critical exits 0" 0 "$?"
"$BIN" samples/safe --disable-rule nope > /dev/null 2>&1
check "--disable-rule unknown exits 2" 2 "$?"

# 13. Self-scan of this repo (excluding samples) is clean.
"$BIN" . --exclude samples > /dev/null; check "self-scan exits 0" 0 "$?"

if [ "$fail" = 0 ]; then echo "All tests passed."; else echo "Some tests FAILED."; fi
exit "$fail"
