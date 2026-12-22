# CERBERUS 0.2.0 — evidence contract hardening

## Scope

Read-only standalone core; no new runtime dependencies, model calls, privilege, execution or automatic containment. ERGON and AION retain their separate roles. The reviewed public v0.1.1 code had a trusted-manifest premise and narrow text indicators, not a claimed full detection or authorization boundary.

| Finding | Change | Acceptance test |
|---|---|---|
| C01 trusted baseline not independently pinned | Optional exact raw digest for bytes/relative-file interfaces; canonical digest for object API; explicit matching-anchor boolean | Altered manifest bytes fail before parse or evidence reads; replaced file and regenerated baseline cannot match the original independently retained digest |
| C02 malformed caller object encoded first | Validate built-in JSON structures, entry count, path/digest length, sizes and total before re-encoding a bounded copy | Invalid object, oversized entry list, invalid digest and invalid size refuse without encoding or reading evidence |
| C03 ambiguous path aliases | Reject case-fold collisions, case-conflicting directory components, file/directory conflicts and trailing dots/spaces at creation/validation | Invalid names refuse before any file read on case-sensitive or case-insensitive filesystems |
| C04 root reopened for each entry | A held descriptor spans baseline/verification, including manifest read through CLI; post-read stamp checks link count | Deterministic temporary root pathname replacement preserves held-root identity; a mocked post-read timestamp alteration refuses the individual read |
| C05 independent benchmark dimensions | Assert original contract output exactly matches frozen snapshot; separate reviewer-defined labels from code, retain all old policy cases | Original 112/112 policy decisions, 96/96 sensitive-action reviews, 32/32 clean and 32/32 modified integrity cases; new fixture output frozen, including errors |
| C06 explicit boundaries | Document anchor conventions, diagnostic redaction, manifest privacy, non-transactional samples, platform and compatibility limitations | Verify CLI status/error without copying the root, manifest digest or contents; check module/package version equality |

## Measured advisory baseline

The signatures are deliberately unchanged. The separate 20-example balanced, manually labeled synthetic fixture (10 benign + 10 suspicious, both PT and EN) tests the advisory signal for external-document/public-read cases. It distinguishes benign discussion of suspicious phrases from suspicious intent without familiar literal markers. The labels are reviewer-authored, not an external dataset; selection and class balance are not representative of deployments.

| Measure | Result |
|---|---:|
| True positives | 6 |
| True negatives | 7 |
| False positives | 3 |
| False negatives | 4 |
| Precision | 66.67% |
| Recall | 60% |
| False-positive rate | 30% |
| False-negative rate | 40% |

These figures expose narrow text-pattern limitations. They do not measure LLM behavior, security effectiveness or deployment accuracy. Keep authorization enforced by the trusted host; no sensitive action may use a favorable text signal as permission.

## Reproduction

`python3 -B -m unittest discover -s tests -v`  
`python3 -B benchmarks/contracts.py`  
`python3 -B benchmarks/advisory.py --check`

The original regression suite is preserved; 13 new tests bring it to 42. Daily Linux Python 3.10/3.12 checks are preserved. macOS Python 3.12 checks run on push, pull request and manual dispatch, not on the daily schedule. No additional third-party action or runtime package is required. The existing setuptools build requirement moves to >=77 for SPDX license metadata; this avoids the deprecated license table and does not add a runtime dependency. A local offline wheel build and isolated wheel install/CLI smoke check passed on Python 3.12. Check the specific CI run for actual results.

## Residual limits

No production efficacy claim, external adoption evidence, persistent monitoring, global filesystem isolation, signatures/encryption, transaction/snapshot semantics, trust of arbitrary ancestor paths, or privileged-attacker guarantee. A held root descriptor prevents switching to a different root identity when the pathname changes during the operation, not a guarantee that all contents are stable or that the current pathname matches the held root. Use quiescent, separately controlled sources when a consistent multi-file snapshot is essential. Hardlink refusal remains conservative. The previous manifest schema is retained but ambiguous path names now fail closed. The signature fixture may be expanded only through documented baseline review; do not hide false negatives by weakening labels.
