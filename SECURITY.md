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
