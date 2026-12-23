# Security Policy

San3 Insani is a local, offline scanner: it reads source files you point
it at and writes reports locally. It makes no network requests and
collects no data.

## Reporting a vulnerability

If you find a security issue in this tool itself (for example, a crafted
source file that crashes the scanner or breaks out of the HTML report),
please open a GitHub issue with a minimal reproducer, or contact the
author through [LinkedIn](https://www.linkedin.com/in/alaa-aljohani-appsec/).
Please do not include other people's private code in a report.

## Scope notes

- Findings are pattern-based and require human review; a clean scan is
  not a guarantee that code is safe.
- Treat generated reports as sensitive: they contain file paths and code
  snippets from the scanned project.
