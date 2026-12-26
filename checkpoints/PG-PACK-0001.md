# PG-PACK-0001: Offline reproducibility source kit

**Scope:** a reviewed source distribution artifact, not an installer, deployment, signed release, or proof of software safety. Base `b4c69ee`. The goal is that a reviewer can receive a single bounded archive of relevant project code, regression tests, documented experiments and approved fixture assets, without copying the developer's entire workspace.

## Review and acceptance

- The versioned `release/source-kit-files.json` contains the explicitly reviewed exact paths. No automatic recursive directory scan or Git metadata is included. Exclude caches, private raw receipts, credentials, environment files, worktrees, unpublished personal files and VM disks. Exact source bytes are copied in a stable caller-controlled local checkout, not a transactional snapshot of live edits.
- Produce a standalone deterministic, uncompressed ZIP with fixed ordering/metadata and a canonical manifest of path, exact bytes and SHA-256. Create only a new output in a stable local directory. No overwrite, remote operation, arbitrary package/install or network.
- Check a separately supplied bounded archive by exact allowed entry set, strict member and manifest validation, duplicate/path/size/hash/metadata refusal; no extraction performed by checker. A consistent kit is not authentication or evidence of origin, completeness of installed dependencies, or an approval to run contained code. Use the verifier from an independently trusted checkout, never code from an untrusted archive. Independently trusted reference hashes or source are still required for provenance.
- Unit, normal QA, independent security/protocol, final hard gate on frozen candidate. Then create a kit once from exact reviewed clean tree, compare deterministic second generation, and validate actual reproducibility by extracting only that self-authored validated kit to an empty private directory for the fixed offline regression entry point using the already installed pinned dependency. Do not extract user-supplied archives. Document all excluded paths and the no-network, no-new-install limit.

## Results

Pending final implementation, independent review and actual source-kit validation. Windows remains a separate gate.
