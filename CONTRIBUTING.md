# Contributing

Thanks for your interest in San3 Insani.

## Build and test

```bash
g++ -std=c++17 -O2 -Wall -Wextra -Werror san3_insani_sast.cpp -o san3_sast
bash tests/run_tests.sh ./san3_sast
```

All tests must pass, and the self-scan (`./san3_sast . --exclude samples`)
must stay clean.

## Guidelines

- Keep it dependency-free: C++17 standard library only.
- New rules need: severity, CWE, bilingual (Arabic/English) message and
  remediation, a vulnerable sample, and a safe counterpart that must not
  flag.
- Claims in docs must be verifiable: no benchmark numbers without a
  named corpus and methodology.
- Prefer precision over recall — a scanner people trust beats one they
  mute. When in doubt, add a test showing the false positive you avoid.
