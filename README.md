# CERBERUS Evidence Gate

![CERBERUS. Evidence Gate. Verify integrity. Keep authorization separate. Three gold corners and three turquoise points represent separate verification decisions.](docs/banner.svg)

[Visual identity / Identidade visual](docs/BRAND.md)

**Local defensive verification, without executing inspected content.** This standalone Python proof of concept produces integrity and advisory trust decisions under explicit resource bounds. It is not an antivirus, endpoint detection system, sandbox, or guaranteed prompt-injection detector.

> **Advisory limitation:** a separate 80-text synthetic paraphrase challenge detected 0/40 suspicious directives (40/40 benign unflagged). All 1,920 sensitive-action decisions required independent authorization; this tests decisions, not host enforcement. [Reproduction and limitations](docs/ADVISORY-HOLDOUT-20261222.md). **PT-BR:** não use indicadores textuais como permissão de execução.

## Features

- Explicit file-list SHA-256 baseline; read-only verification with status and reason codes (no copied file contents or absolute paths).
- Descriptor-relative POSIX file reads that reject traversal, symlinks, nonregular files, hardlinks, cross-device paths and oversized inputs.
- Bounded advisory review of text. Sensitive action classes always require independent authorization, even if the text has no suspicious indicators.
- Zero Python runtime dependencies, no model, network, shell, system-wide scanning, deletion, automatic containment or privileged execution.

## Try with synthetic data

On macOS or Linux with Python 3.10+, no package installation is needed:

```sh
git clone https://github.com/engel214/cerberus-evidence-gate.git
cd cerberus-evidence-gate
python3 -B -m cerberus_gate baseline --root examples --file note.txt > examples/local-manifest.json
python3 -B -m cerberus_gate verify --root examples --manifest local-manifest.json
python3 -B -m cerberus_gate review --root examples --file note.txt --origin external-document --action read-public
python3 -B -m unittest discover -s tests -v
python3 -B benchmarks/contracts.py
python3 -B benchmarks/advisory.py --check
```

A baseline must be generated from a trusted origin and stored securely; it includes file names, sizes and digests, so do not upload real baselines to public issues or unapproved services. Verification reports contain entry indices and reason codes, not paths or file text. Exit 0: baseline created / verified / read-only candidate; 2: invalid or unreadable input; 3: review required. The application remains responsible for authorization, trust metadata, human approval and tool access. Do not pass attack-controlled labels as trusted metadata.

## Evidence

26 initial local regression tests were executed, covering malformed manifests, duplicate keys, traversal, symlink, hardlink, FIFO, byte budgets, same-file changes and CLI paths. 112 controlled policy cases and 64 clean/mutated integrity checks were executed in a separate synthetic benchmark. All passed. This measures the defined contract, **not** accuracy on adversarial or real-world attack traffic.

[Benchmark](benchmarks/contract-result.json) · [Threat model](SECURITY.md) · [Comparison and roadmap](docs/TECHNICAL.md).

### Português

Ferramenta local de verificação de integridade e avaliação consultiva de confiança de textos. Opera somente leitura; não executa, envia, exclui ou coloca arquivos em quarentena. A ausência de indicadores não prova segurança. Guarde manifestos reais em ambiente privado.


## v0.1.1
Per-entry baseline-size read bounds protect later checks from growing files. [Audit, evidence and continuous verification](docs/AUDIT-0.1.1.md). 29 regression tests, 112 synthetic policy and 64 integrity cases maintained.

## v0.2.0 — trusted manifest anchor and bounded verification

- Optional independently trusted manifest SHA-256. For files, compare the hash of the **exact manifest bytes**, including whitespace or terminal newline, before parsing or evidence reads.
- `verify_bytes(root, raw, expected_manifest_sha256=digest)` checks those exact bytes; `verify_manifest(root, name, expected_manifest_sha256=digest)` reads a relative manifest and its evidence under one held root descriptor.
- The existing `verify(root, manifest)` remains available. Its optional digest checks the canonical ASCII JSON representation from `encode(manifest).encode("ascii")`, **without** a newline; do not confuse this with the file hash.
- Reports add `trusted_digest_checked`. When false, verification is internal consistency against a supplied baseline only; true means a supplied digest matched, not that the digest came from a trustworthy authority.
- Ambiguous case aliases, directory/file conflicts, and components with trailing dots/spaces are now rejected by both baseline and manifest APIs; older ambiguous manifests must be recreated from trusted input. Root is held only for each operation: results represent individual sampled reads, not an atomic tree snapshot.

Example using the synthetic manifest created above:

```sh
# For real operations, record this value at trusted baseline creation in separate protected storage.
digest=$(python3 -c 'import hashlib; from pathlib import Path; print(hashlib.sha256(Path("examples/local-manifest.json").read_bytes()).hexdigest())')
python3 -B -m cerberus_gate verify --root examples --manifest local-manifest.json --expect-manifest-sha256 "$digest"
```

Never recompute the expected digest from an untrusted or suspect manifest at verification time. For sensitive digests, prefer handing the expected value to the API from protected storage instead of exposing it in command arguments or logs. An anchor mismatch/invalid digest refuses verification (CLI exit 2, redacted JSON error). Syntax errors from the argument parser are ordinary command usage errors, not integrity reports.

[Audit, scoped evidence and migration](docs/AUDIT-0.2.0.md). The original 112 policy/64 integrity case snapshot remains unchanged. A separate 20-example synthetic PT/EN fixture reveals **6/10 suspicious indicators detected and 3/10 benign examples flagged**; the sensitive-action review gate is unchanged. This deliberately documents limitations, not detection performance in real incidents. No claim of improved attack detection.

**PT-BR:** a versão 0.2.0 permite verificar um hash previamente confiável do manifesto, recusa caminhos ambíguos e mantém a mesma raiz por descritor durante cada operação. O relatório distingue se esse hash foi comparado. Não é assinatura, autorização, antivírus ou garantia de segurança futura.

## v0.2.1 — hardened diagnostic output

Verification reports and runtime CLI errors contain only fixed reason codes, bounded counts and entry indices. Unknown error text is never copied to the output. An inconsistent internal report returns `review-required`. Manifests created for v0.2.0 remain valid, and no known disclosure led to this release. [Details](SECURITY.md#diagnostic-error-redaction).

**PT-BR:** os relatórios de verificação e os erros de execução da linha de comando mostram só códigos fixos, contagens limitadas e índices. Textos de erro desconhecidos nunca são copiados para a saída. Os manifestos criados para a v0.2.0 continuam válidos, e não há vazamento conhecido.
