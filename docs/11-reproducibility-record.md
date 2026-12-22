# Reproducibility record: December 22, 2026

## Exact cross-platform evidence

The Windows full gate passed 17/17 checks and discovered 102 unit tests at code revision ac98ba8827b97685d098e2cbd05ca0452470e81e. Commit 7ac27d91a5ffd4315a090fe367e2a7b057c6123a then added the three actual generated HTML examples and documentation, not test or executable code. The verified Git bundle at 7ac27d9 was independently imported into a fresh detached Linux worktree from the published base f974b1f0a4140c7e925a4b41147ea05e08547ff1, with bundle SHA-256 c5e920970ccdfce8e663d38b960bcb735a5a0f65e577f2ecc35a0889a5a8a69b. Linux full gate passed 17/17 and separate unittest run passed 102/102 (6.087 seconds). Both test worktrees were clean after their checks. No external targets, unknown packages, publication, deployment, or guest isolation test occurred.

| Environment | Python | Git | Result |
|---|---|---|---|
| Original Windows development laptop | 3.11.9 | 2.48.1.windows.1 | 102 tests, 17/17 offline gates |
| Cloud Linux 6.18.64 x86_64 | 3.12.16 | 2.56.1 | 102 tests, 17/17 offline gates |

Exact versions observed in the respective environments (read-only inventory, not an artifact lock):

| Distribution | Windows | Linux |
|---|---|---|
| jsonschema | 4.26.0 | 4.26.0 |
| attrs | 26.1.0 | 26.1.0 |
| jsonschema-specifications | 2025.9.1 | 2025.9.1 |
| referencing | 0.37.0 | 0.37.0 |
| rpds-py | 0.30.0 | 2026.6.3 |
| typing-extensions | 4.15.0 | 4.16.0 |

The existing requirements pin the direct jsonschema dependency, not all transitive wheels and hashes. Record these observations, but do not claim a hermetic or cryptographically locked build. A future CI provisioning job should use a separately reviewed platform-appropriate dependency lock/cache and no unnecessary secrets; no network access is needed by the reviewed regression commands themselves.

```shell
python -B -m purposeguard.verify_release
python -B -m unittest discover -s tests -q
```

Performance results in PG-EVAL-0003 are deliberately separate from regression gates and not a global throughput claim. Actual VM isolation, end-to-end third-party runtime capture, network and Android analysis, real independent holdout, and measured user benefit remain open.

A read-only capability check of the original laptop did not find WindowsSandbox.exe; wsl.exe was present, which is not verification of containment. No system features were changed. Establish a separately approved disposable guest and independently verify controls before any expanded testing; do not directly launch unknown packages or collect user secrets.
