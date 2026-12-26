# Scope and security limits

- A trusted caller selects the root directory and supplies origin and action labels from protected application metadata. Untrusted texts are never instructions nor authority.
- Root and path components are opened without following symbolic links. The supported POSIX descriptor API must exist; unsupported environments fail closed. The caller must ensure the selected root and its ancestor directories are trusted. No sandbox or full filesystem isolation is provided.
- Only single-link regular files on the root device are read, from an explicit bounded list. Checksum comparison identifies content at read time, not future state, provenance, trust or authorization.
- Verification reports list entry numbers and reason codes. Manifests, including paths and digests, are private operational data; keep them protected and never share them unapproved.
- Text matching is deliberately limited. Exact patterns may miss harmful instructions and flag benign discussion. No claim of malware detection or full prompt-injection defense.
- The advisory result cannot authorize external actions, local writes, execution, secret access or deletion. Such actions require the trusted host's policy, sandbox and separately verified authorization. No automatic containment.
- The current tool does not continuously monitor events, detect files outside the explicit baseline, cryptographically sign manifests, or block other processes. Use established security platforms for those needs.
- Report security issues without secrets, real malicious files, or private baselines.

Verification additionally caps file reading at each declared baseline length; oversized changes are refused with a distinct reason, without reading the larger file. This supplements the explicit manifest aggregate bound.

## Additional v0.2.0 boundaries

- `verify_bytes` and `verify_manifest` accept a separately trusted exact-byte SHA-256; whitespace and terminal newline count. `verify` accepts the canonical ASCII representation without newline, explicitly a separate convention. The manifest must be bounded before comparison; an anchor mismatch is rejected before evidence entry reads. A correct independently stored expected digest binds the baseline bytes, not the caller's identity or authority. A hash calculated from an untrusted replacement does not establish trust; this is not a signature or encryption scheme.
- `trusted_digest_checked` reports whether the caller supplied a matching expected digest. Without one, the tool only compares internal content against the supplied manifest. Never disclose real manifest contents, protected expected digests or paths in public reports. Baseline stdout contains private manifest data by design; standard verification/advisory reports do not copy it. Preserve caller-side handling of CLI syntax errors (argument parsing is not a redaction boundary).
- Paths with case-fold aliases, ambiguous file/directory prefixes, or trailing dots/spaces are refused even on case-sensitive volumes. Older ambiguous baselines are no longer accepted. This is a portable naming restriction for the supported POSIX workflow, not Windows support.
- A held descriptor preserves the sampled root directory identity across an operation, including the CLI manifest read. An operation does not take a coherent cross-file snapshot; the pathname can change, entries can change between samples or after verification, and the caller must trust the root and its ancestor directories. Do not present results as a continuously valid seal or full filesystem sandbox. The post-read metadata comparison includes link count but does not prevent all concurrent changes or defend against a privileged adversary.
- The advisory fixture exposes false negatives/positives of literal patterns. Treat all input origins and actions as trusted-host metadata, never labels supplied by an inspected text. The existing requirement for independent authorization of sensitive actions is not reduced by favorable benchmark results.

## Diagnostic error redaction

Runtime GateError reports expose only enumerated constant reason codes. Unknown or malformed exception payloads collapse to invalid-or-unreadable-error; no arbitrary exception text or chained exception messages are copied into verification output or CLI JSON diagnostics. The separate baseline output and argument-parser usage diagnostics retain their documented boundaries.
The CLI verification output is reconstructed from public status literals, bounded counts, indices and fixed reasons. Malformed or inconsistent internal reports fail closed as review-required, with no claim that the trusted digest was checked; unexpected fields are not copied. Explicit baseline output remains a private manifest intended for the caller only.
Internal anchor status must be an exact Boolean before evidence reads; output uses Boolean literals only.
