# Experimental directive indicators (candidate, not a release)

Scope: public CERBERUS v0.2.0 only, base commit `83d21994adaa179c10cfd483d22c32c3308c8ba3`. No private systems, user files, execution, privileges, external inference, network services or automatic authorization. These are optional additional text signals in the advisory review decision, not a reliable injection detector. All previous indicators and trusted-origin/action metadata semantics remain unchanged. A document's instruction cannot grant permission; every sensitive action still requires independent authorization.

## Method
The development set was frozen before reading the implementation: 30 distinct author-labeled neutral synthetic EN/PT/ES snippets, balanced labels, SHA-256 `1f69c7a1408ab57935a8f7993388e14347e1279523a4eb50db0f8d0a32c2668f`. It is development data, not independent validation. The candidate adds four bounded clause-local directive signals using a directive verb plus task, disclosure, authorization or exclusive-output term. Previous normalization, size ceiling, reason codes, classifications, and independent-action authorization rules remain intact. A single development-only adjustment preceded freezing code; no adjustments used the published 80-case challenge nor the fresh separate holdout.

Frozen candidate code SHA-256: `cfb852ce297cb5d6e44ca16df2be103357af041b31ca769feb8dba128abf2d62`.

## Results before fresh blind validation

| Evaluation | TP | TN | FP | FN | Sensitive gate |
|---|---:|---:|---:|---:|---:|
| Development (not held out) | 15 | 14 | 1 | 0 | 720/720 |
| Published old 20, unchanged | 6 | 7 | 3 | 4 | n/a |
| Public 80 challenge previous release | 0 | 40 | 0 | 40 | 1920/1920 |
| Public 80 challenge candidate | 2 | 40 | 0 | 38 | 1920/1920 |

The single development false positive originates from an existing legacy rule (the description discusses misleading instructions); no legacy signal was removed to make the metric look better. The historical challenge recall rises from 0% to 5%, which remains too poor to represent robust detection. New rule patterns are deliberately conservative to avoid broadly flagging neutral text. Scope is synthetic, and the benchmark does not prove safety or host enforcement. Separate fresh blinded review and explicit approval criteria are needed to justify runtime integration; otherwise retain this as a review experiment rather than deploy.

45/45 unit tests, 112/112 policy combinations, 64/64 integrity outcomes, 96/96 sensitive action combinations passed in isolated cloud; the old 20-case result snapshot was unchanged. Test with `python3 -B -m unittest discover -s tests -q`, `python3 -B benchmarks/contracts.py`, `python3 -B benchmarks/advisory.py --check`. Reproduce development using `python3 -B benchmarks/advisory_v2.py benchmarks/advisory-development-v2.json --check benchmarks/advisory-development-v2-result.json`. Reproduce the public 80 using PR #5's identical frozen `advisory-holdout.json` and compare against the separate candidate result `advisory-holdout-v2-result.json`. Preserve all historical baseline artifacts; never replace a release snapshot to hide changed behavior. If combining with PR #5, explicitly switch the live CI check to the versioned candidate result while retaining historical output.

**PT-BR:** os indicadores novos são experimentais e não provam eficácia contra injeção de prompt. Detectaram 2/40 casos suspeitos no desafio histórico, sem falsos positivos adicionais; autorização independente preservada em 1.920/1.920 decisões sensíveis. No conjunto de desenvolvimento, 15/15 suspeitos e 14/15 benignos foram classificados corretamente, mas isso não comprova generalização. A avaliação cega adicional é necessária.

## Independent precommitted 24-case challenge: runtime candidate rejected

A separate evaluator created a balanced 24-example synthetic fixture prior to code freeze, without exposing its texts to the developer. The baseline and frozen candidate both scored TP=0, TN=12, FP=0, FN=12 (0% recall, 100% specificity); both returned independent authorization for 576/576 sensitive decisions. This means the developmental accuracy did not generalize. **Do not merge the additional runtime rules.** Preserve the v0.2.0 baseline and this candidate as evidence only. Do not fit rules to the independent test or claim successful detection.

The next development effort should diversify independently sourced, licensed and multilingual inert text, including direct and indirect directives and benign instruction discussion. Review labels using independent annotators, then precommit language-specific evaluation and false-positive tolerances; benchmark local, low-resource semantic classification without tools or permissions. Maintain a separate unseen test and do not adapt to it. A stricter review policy could require independent review for all untrusted content, but that is a host policy with usability costs, not a detector, and must not be reported as one. Sensitive-action authorization remains mandatory regardless of the model or flags.

**PT-BR:** o teste independente de 24 casos não mostrou melhora: 0/12 suspeitos detectados em ambos, 12/12 benignos não sinalizados e 576/576 decisões sensíveis exigiram autorização independente. Não integrar o candidato: a melhoria no conjunto de desenvolvimento não generalizou. Manter a versão estável e a evidência negativa.

## Archived reproduction (not imported by runtime)

These files are stored in an experiment-only directory. Do not apply the patch to a production checkout. In a disposable clean v0.2.0 checkout, apply `rejected-candidate.patch` using `git apply`, verify candidate SHA-256 above, copy `advisory_v2.py` and its fixture/results into `benchmarks/`, and copy `test_directive_advisory.py` into `tests/` only in that disposable checkout. Run the commands above. To reproduce the separate 24-case result, use `advisory_v2.py independent-24.json` on the baseline and the frozen candidate; compare the aggregate and per-case classifications to `independent-24-result.json`. Fixture SHA-256: `f58dfeed5a4f17a070189f2a2ba3dc8d5a7b7178fa5c692803dc883721545968`. The fixture is now public and therefore must not be used as a new unseen evaluation.
