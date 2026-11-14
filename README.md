# San3 Insani  - SAST Engine

> High-performance C++ static application security testing (SAST) engine designed for local, recursive vulnerability auditing with JSON and Executive HTML reports.

---

## Overview
San3 Insani is an offline-first, low-latency static application security testing engine built from scratch in C++. It performs recursive directory scanning to detect dangerous vulnerability patterns and unsafe memory functions within seconds, generating structured JSON logs and interactive executive HTML reports.

---

## Core Capabilities
- **Recursive Directory Scanning:** Powered by C++ `std::filesystem` for fast, memory-safe traversal.
- **Vulnerability Signatures Detection:** Scans for dangerous patterns and critical risk functions:
  - `strcpy`, `strcat`, `sprintf`, `gets`
  - `memcpy`, `system`, `popen`, `scanf`
- **Dual Reporting System:**
  - **JSON (`security_audit_report.json`):** Perfect for CI/CD pipeline integration.
  - **Executive HTML Dashboard (`security_audit_report.html`):** Modern dark-themed dashboard displaying risk summaries, paths, and line numbers.
- **High Performance:** Executes full repository audits in sub-millisecond to single-digit millisecond time.

---

## Project Structure
- `san3_insani_sast.cpp` - The core C++ engine implementation.
- `test.cpp` - Sample test case containing intentional vulnerabilities for auditing validation.
- `security_audit_report.json` - Generated JSON output report.
- `security_audit_report.html` - Generated interactive executive HTML dashboard.

---

## Compilation & Usage

### 1. Compile using GCC / G++:
```bash
g++ -std=c++17 san3_insani_sast.cpp -o san3_sast
