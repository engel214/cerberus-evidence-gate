# Changelog

## Unreleased
License changed from MIT to Apache 2.0. Versions already published stay under MIT.

## 0.2.1 — 2026-12-26
Hardened diagnostic output. Verification reports and runtime CLI errors now contain only fixed reason codes, bounded counts and entry indices. Unknown or malformed error text is replaced by `invalid-or-unreadable-error`, and an inconsistent internal report returns `review-required`. A non-Boolean internal anchor status is refused. The preventive code-scanning alert that led to this change is closed. No disclosure is known. Valid manifests, exit codes and the report schema are unchanged. 52 regression tests.

## 0.2.0 — 2026-12-22
Optional exact-byte trusted manifest anchor (canonical variant for the object API), pre-encoding bounded manifest validation, unambiguous path rules, a held root descriptor per operation and explicit anchor status. Frozen contract output, separate measured synthetic PT/EN advisory limitations, version check and supported-platform CI coverage.

## 0.1.1 — 2026-12-22
Per-entry declared-size verification, three regression tests, unchanged synthetic contracts and daily/manual CI checks.

## 0.1.0 — 2026-12-22
Initial read-only candidate: explicit integrity baselines, bounded verification, advisory origin/action review and reproducible contract tests.
