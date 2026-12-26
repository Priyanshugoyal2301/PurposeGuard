# PG-PACK-0001: Offline reproducibility source kit

**Scope:** a reviewed source distribution artifact, not an installer, deployment, signed release, or proof of software safety. Base `b4c69ee`. The goal is that a reviewer can receive a single bounded archive of relevant project code, regression tests, documented experiments and approved fixture assets, without copying the developer's entire workspace.

## Review and acceptance

- The versioned `release/source-kit-files.json` contains the explicitly reviewed exact paths. No automatic recursive directory scan or Git metadata is included. Exclude caches, private raw receipts, credentials, environment files, worktrees, unpublished personal files and VM disks. Exact source bytes are copied in a stable caller-controlled local checkout, not a transactional snapshot of live edits.
- Produce a standalone deterministic, uncompressed ZIP with fixed ordering/metadata and a canonical manifest of path, exact bytes and SHA-256. Create only a new output in a stable local directory. No overwrite, remote operation, arbitrary package/install or network.
- Check a separately supplied bounded archive by exact allowed entry set, strict member and manifest validation, duplicate/path/size/hash/metadata refusal; no extraction performed by checker. A consistent kit is not authentication or evidence of origin, completeness of installed dependencies, or an approval to run contained code. Use the verifier from an independently trusted checkout, never code from an untrusted archive. Independently trusted reference hashes or source are still required for provenance.
- Unit, normal QA, independent security/protocol, final hard gate on frozen candidate. Then create a kit once from exact reviewed clean tree, compare deterministic second generation, and validate actual reproducibility by extracting only that self-authored validated kit to an empty private directory for the fixed offline regression entry point using the already installed pinned dependency. Do not extract user-supplied archives. Document all excluded paths and the no-network, no-new-install limit.

## Results

Frozen initial implementation `9ddfee54918f54b53ddfaf71ae78e9d44cb7a373` was rejected by final hard QA: injected post-open input fdopen or output fstat/fdopen failures leaked owned descriptors (263/266 passed). Corrected candidate `1ee90a1829a8df4b01c233e5c9a7e74cc4354898`, source blob `a3b7f189c68671794ad59e986a430711141de6e7`, tests `5321c3e83a6470a05edde929e05c199a6c3c956b`, and fixed inventory blob `5bab54eda988087bce31cb3414c6182141759b7a`. It keeps descriptor ownership in a finally-protected lifetime; unknown-identity failed outputs may be retained rather than deleting an unverified name. The same independent hard tester retested all original failures and full suite.

| Ordinary Linux verification | Actual outcome |
| --- | --- |
| Focused packaging tests | 14/14 |
| Independent normal QA | 92/92 distinct toy cases repeated on Python 3.12.16 and 3.13.5; 10 injected ownership faults included |
| Independent protocol | 22/22 |
| Independent security | 132/132 (85 original and 47 ownership/failure checks) |
| Independent dedicated hard test | 266/266 on each Linux interpreter, no remaining blocker; repeated cases not counted twice |
| `python -B -m unittest discover -s tests -q` | 453/453 |
| `python -B -m purposeguard.verify_release` | 20/20, exit 0 |

After freeze, two actual `python -B -m purposeguard source-kit --out ...` builds from the clean exact candidate yielded byte-identical 1,408,265-byte archives, SHA-256 `1ceb2ae6332cac4f0ed296dc86e682b8781dc7e3dd3a7f10957c236d32fac9db`. The public `--check` command passed on Linux Python 3.12.16 and 3.13.5. A separate reviewer checked all 288 selected files (1,331,068 payload bytes), sole 37,665-byte canonical manifest, member ordering/metadata/CRC and SHA-256, exact Git source bytes, eight exclusions and three false scope flags.

Only the self-authored verified kit was unpacked into a new private directory (289 files including manifest, no Git history or environment), with independent exact-path and byte checks. With the already installed pinned dependency, the unpacked kit passed all 20 fixed offline release gates, including the unit suite. No installation, remote network, arbitrary uploaded archive extraction, VM action or publication. The archived candidate predates this results-only documentation commit; a subsequent checkout containing these notes will legitimately produce a different archival digest. Windows regression, actual Windows file semantics and runtime isolation remain separate gates.
