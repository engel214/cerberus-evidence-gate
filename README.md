# CERBERUS Evidence Gate

![CERBERUS | Evidence before action](docs/banner.svg)

**Local defensive verification, without executing inspected content.** This standalone Python proof of concept produces integrity and advisory trust decisions under explicit resource bounds. It is not an antivirus, endpoint detection system, sandbox, or guaranteed prompt-injection detector.

## Features

- Explicit file-list SHA-256 baseline; read-only verification with status and reason codes (no copied file contents or absolute paths).
- Descriptor-relative POSIX file reads that reject traversal, symlinks, nonregular files, hardlinks, cross-device paths and oversized inputs.
- Bounded advisory review of text. Sensitive action classes always require independent authorization, even if the text has no suspicious indicators.
- Zero Python runtime dependencies, no model, network, shell, system-wide scanning, deletion, automatic containment or privileged execution.

## Try with synthetic data

Run from the project directory on a supported macOS/Linux Python 3.10+ installation:

```sh
python3 -B -m cerberus_gate baseline --root examples --file note.txt > examples/local-manifest.json
python3 -B -m cerberus_gate verify --root examples --manifest local-manifest.json
python3 -B -m cerberus_gate review --root examples --file note.txt --origin external-document --action read-public
python3 -B -m unittest discover -s tests -v
python3 -B benchmarks/contracts.py
```

A baseline must be generated from a trusted origin and stored securely; it includes file names, sizes and digests, so do not upload real baselines to public issues or unapproved services. Verification reports contain entry indices and reason codes, not paths or file text. Exit 0: baseline created / verified / read-only candidate; 2: invalid or unreadable input; 3: review required. The application remains responsible for authorization, trust metadata, human approval and tool access. Do not pass attack-controlled labels as trusted metadata.

## Evidence

26 initial local regression tests were executed, covering malformed manifests, duplicate keys, traversal, symlink, hardlink, FIFO, byte budgets, same-file changes and CLI paths. 112 controlled policy cases and 64 clean/mutated integrity checks were executed in a separate synthetic benchmark. All passed. This measures the defined contract, **not** accuracy on adversarial or real-world attack traffic.

[Benchmark](benchmarks/contract-result.json) · [Threat model](SECURITY.md) · [Comparison and roadmap](docs/TECHNICAL.md).

### Português

Ferramenta local de verificação de integridade e avaliação consultiva de confiança de textos. Opera somente leitura; não executa, envia, exclui ou coloca arquivos em quarentena. A ausência de indicadores não prova segurança. Guarde manifestos reais em ambiente privado.


## v0.1.1
Per-entry baseline-size read bounds protect later checks from growing files. [Audit, evidence and continuous verification](docs/AUDIT-0.1.1.md). 29 regression tests, 112 synthetic policy and 64 integrity cases maintained.
