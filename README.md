# Sovereign Workbench Plugins

Local, hash-bound capability plugins for
[Sovereign Knowledge Workbench](https://github.com/domannand95-svg/sovereign-knowledge-workbench),
[BKI](https://github.com/domannand95-svg/knowledge-infrastructure-bootstrap-kit),
and [Sovereign OS](https://github.com/domannand95-svg/sovereign-os).

Plugins analyze explicitly supplied files and return candidate records. They
have no authority to move, delete, publish, upload, email, promote, or grant
capabilities. Every result binds to the SHA-256 of its input.

## Included plugins

| Plugin | Purpose |
| --- | --- |
| `archive.inspect` | Inspect ZIP membership and flag path traversal without extraction |
| `document.extract` | Extract bounded text from text, PDF, DOCX, PPTX, and HTML |
| `media.metadata` | Read image dimensions and selected EXIF fields |
| `privacy.detect` | Detect sensitive-data candidates for privacy review |
| `research.claims` | Extract DOI, URL, and explicit research-gap candidates |

## Local setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,documents,media]"
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\swp.exe list
```

Run one bounded plugin:

```powershell
.\.venv\Scripts\swp.exe run privacy.detect C:\path\to\document.md
```

## Contract

Every successful response is `sovereign.plugin.result.v1`, has `status` set to
`candidate`, `authority` set to `none`, and includes the exact `input_sha256`.
The CLI rejects symbolic links, unsupported suffixes, oversized inputs, unknown
plugins, duplicate plugin identities, and result-binding violations.

The input is read once: the hash covers exactly the bytes every plugin analyses,
and the size limit applies to the bytes read. A request built from a path alone is
re-read and checked against its hash before analysis; a mismatch is refused.

Every plugin run by the CLI, and every PDF, DOCX and PPTX whoever asks for it, is analysed in a
child process that receives the bytes and not the path. The operating system limits its memory,
CPU time, wall time, process count and output (60 seconds and 1 GiB; Office conversion gets 300
seconds and 4 GiB). At a limit the child and anything it started are stopped, and the result is
marked incomplete with `WorkerLimitExceeded` or `WorkerFailed`. DOCX and PPTX files that declare
more than 256 MiB of expanded content are refused before conversion. On Linux the memory limit is
per process. The child is a resource limit, not a sandbox: it does not restrict network access. Office conversion also runs its maths library on one thread, because Linux counts memory that library reserves for each thread.

Machine-readable manifest and result contracts are published under `schemas/`
for BKI and Sovereign consumers. Schema compatibility never grants authority.

Optional libraries are grouped by capability so a laptop installs only what it
needs. Network access is denied by every built-in manifest. Future research,
transcription, semantic-search, and dispatch adapters must declare network,
model, and capability requirements explicitly and remain subordinate to
Sovereign authorization.
