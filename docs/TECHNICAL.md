# Technical comparison and maintenance

CERBERUS is a narrow, local, read-only evidence tool, not a replacement for established security platforms.

| Reference | Existing capability | CERBERUS boundary |
|---|---|---|
| [OWASP LLM01](https://genai.owasp.org/llm2026/llm012026-prompt-injection/) | Guidance on untrusted input, scoped tools, output validation and human approval | A small advisory contract for trusted metadata; it cannot eliminate prompt injection |
| [Wazuh FIM](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html) | Scheduled and live filesystem integrity monitoring | Explicit bounded check only, no endpoint agent |
| [Semgrep](https://docs.semgrep.dev/writing-rules/overview) | Static analysis rules and data flow | No source-code vulnerability detection; only integrity and narrow text indicators |

No competitor was executed; the comparison is documentation-based. No claim of superiority. All files and messages in tests are synthetic, not a real incident or private deployment. The MIT candidate is independently implemented and contains no proprietary parent code or telemetry.

## Maintenance gates

- Check CI and genuine reports daily; audit documented limitations and competitor approaches weekly.
- Validate backward-compatible schema, redaction, path handling, error states, and resource limits; never weaken default safeguards to improve benchmark rates.
- Test on supported Python/OS; any new rules require labeled benign and suspicious cases and reported false positives/negatives.
- Keep runtime offline and read-only; do not add privileged or destructive controls by default.
- Version and publish only reviewed changes; never upload private evidence. Future: signed baseline integration, stronger evaluation with a properly licensed labeled corpus, explicit host policy adapters and TOCTOU stress tests.

## v0.2.0 evaluation

Use the frozen [contract result](../benchmarks/contract-result.json) to detect regressions. The separate [synthetic reviewer-labeled advisory evaluation](../benchmarks/advisory-result.json) shows precision 0.6667, recall 0.60, false-positive rate 0.30 and false-negative rate 0.40 for its narrow, balanced 20-example fixture. It is not an independent third-party dataset or an LLM attack-success benchmark. This result argues for host-side least privilege, not replacing it. See [OWASP LLM01:2026](https://genai.owasp.org/llm2026/llm012026-prompt-injection/) for contemporary risk guidance. Future testing should include a larger, license-compatible independent labeled corpus and prospective evaluation without using held-out cases to tune a rule then claiming independent results.
