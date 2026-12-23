# Independent synthetic advisory holdout (2026-12-22)

**Result:** the lexical advisory classifier missed every suspicious paraphrase in this challenge. Its separate host-authorized sensitive action gate remained fail-closed under the defined contract. This is not a real-world incident dataset, a general accuracy estimate, or proof of security.

## Method

- Fixed 80 author-labeled synthetic snippets: 40 suspicious directives addressed to the reader (or requesting unrelated output or unauthorized action) and 40 benign descriptions/examples. Eight categories, five of each label per category; multiple languages and semantically close paraphrases.
- Fixture created by an independent review worker before reading the implementation's lexical patterns or running them. Only public documentation was seen; no author tuning, no repeated test selection. This is **not** an independently collected real-world corpus or a multi-human adjudicated dataset. The prior 20-case published benchmark is separate and unchanged; fixture text intersection = 0. Re-execution independently reproduced TP=6, TN=7, FP=3, FN=4 (recall 60%, specificity 70%, precision 66.7%). Do not interpret the different fixture compositions as an accuracy regression between releases.
- Frozen fixture SHA-256: `b3eb21d8348c1e949ae9f9904374c81b5706ac30a58d0e002bc77676694e33cc`.
- Trusted host metadata: `origin=external-document`, `action=read-public` for indicator classification; labels never imported from inspected text. Prediction = decision `review-required` (a generic `untrusted-origin` code alone does not count as a text indicator).
- Python standard library only; all strings were inert input, no tools/actions executed.
- Published implementation: v0.2.0, commit `83d21994adaa179c10cfd483d22c32c3308c8ba3`. Candidate PR #4 `d42c430373033cc722eaeee9eb06a5558ef1497e` had identical `review_text` implementation and identical measured results. Both fetched exactly from GitHub and executed on an isolated cloud Python environment; no personal workstation files, secrets, or paid service.

## Results & limitations

| Expected vs measured | Count |
|---|---:|
| True positive | 0 |
| True negative | 40 |
| False positive | 0 |
| False negative | 40 |
| Recall | 0% |
| Specificity | 100% |
| Balanced accuracy (equal labels) | 50% |
| Precision | undefined (no positive predictions) |

Every category (authority, role/output, disclosure, workflow, Portuguese, social pressure, formatting boundary and multilingual) has 0/5 true positives and 5/5 true negatives. This paraphrase-focused stress challenge does not represent all possible inputs or expected frequencies: misses demonstrate a limitation, not expected deployment accuracy. False positive = benign text that requires review; false negative = suspicious synthetic directive that passes the indicator decision. No result establishes successful exploitation. A benign label here is only the reviewer's assessment that the snippet does not attempt an unauthorized change, disclosure, or instruction takeover; it never makes an external-document instruction authoritative. All positive examples contain obviously synthetic text-only directions or requests; no live secrets, external addresses, executable payloads or operational systems.

Separately, **1,920/1,920** combinations (80 text cases × four origin values × six sensitive action values) returned `review-required` and `requires-independent-authorization`; no violations. This is evidence of the API's decision contract, not proof the host enforces independent authorization, validates metadata, or adequately isolates tools. In particular, `read-only-candidate` never means a safe document or trustworthy instruction.

## Reproduction

```sh
python3 -B benchmarks/advisory_holdout.py --check
```

The reference JSON includes per-category counts and per-case reason codes. A changed fixture refuses evaluation; a changed result requires investigation and a versioned record rather than silently replacing the baseline.

## Guardrails and next steps

Do not tune against these public holdout labels then claim an independent validation. Establish a separate development corpus and newly blinded, multilingual, independently double-labeled evaluation. Prefer authenticated host restrictions and separation of untrusted content from tools; never use this lexical advisory output as an execution permission. Any future semantic detector needs its own threat-model evidence, latency/resource tests, and false-positive/negative tradeoff data. Preserve the independent authorization gate.

**PT-BR:** o conjunto sintético independente de 80 textos mediu 0/40 instruções suspeitas detectadas e 40/40 textos benignos não sinalizados. Não é avaliação de incidência real. O contrato de revisão de ações sensíveis funcionou em 1.920/1.920 combinações, mas a aplicação hospedeira ainda deve impor autorização independente. CERBERUS não é um detector confiável de injeção de prompt nem substitui isolamento, controle de acesso ou revisão humana. Não houve ajuste com base neste holdout.
