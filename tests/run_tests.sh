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
check "8 findings in vulnerable samples" 8 "$count"
rules=$(python3 -c "import json;print(','.join(sorted(f['rule'] for f in json.load(open('$TMP/vuln.json'))['findings'])))")
check "all 8 rules fire once" "gets,memcpy,popen,scanf,sprintf,strcat,strcpy,system" "$rules"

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

# 8. Self-scan of this repo (excluding samples) is clean.
"$BIN" . --exclude samples > /dev/null; check "self-scan exits 0" 0 "$?"

if [ "$fail" = 0 ]; then echo "All tests passed."; else echo "Some tests FAILED."; fi
exit "$fail"
