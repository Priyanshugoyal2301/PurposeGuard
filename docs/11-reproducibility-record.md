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

## Historical verified static-intake checkpoint

Windows Python 3.11.9: 114 discovered unit tests and all 18 full fixed offline gates passed at code revision 9a1813ba5f55f549d98b41c3d412aa148c160596. The later exact checkpoint 35817a87ff247d0fa2ec5232faa7f92c20b37a54 contains the same tested code plus documentation; independent Linux 6.18.64 x86_64 / Python 3.12.16 imported the SHA-256-verified Git bundle (67f14be08a51b03f509bca64167110dae6d7310f1cde97a27523e8bbf0ebbc4f, required public base f974b1f0a4140c7e925a4b41147ea05e08547ff1) in a clean detached checkout. `python -B -m purposeguard verify` passed 18/18, and the separate 114-test suite passed in 6.701 seconds with a clean checkout afterward. The actual Linux metadata command independently produced the fixed jsonschema candidate with unknown read/write/network permissions, review required, and null contract.

The optional [Windows](../constraints/windows-py311.txt) and [Linux](../constraints/linux-py312.txt) constraints preserve the six observed distribution versions listed above. Windows installed versions were independently rechecked; Linux constraints mirror its recorded environment. These are optional version constraints, not cryptographically verified artifact locks or a guarantee of complete resolved dependencies. No dependencies were downloaded or installed by this verification.

The standard-path executable lookups on the original laptop did not find Windows Sandbox, Hyper-V VMConnect, VirtualBox VBoxManage or VMware vmrun. That is a limited discovery observation, not a definitive OS capability assessment. No system setting was changed. Actual dedicated guest qualification requires an independently verified environment and separate authorization; ordinary WSL or the general development cloud are not a verified sandbox.

## December 23, 2026 update

See [dated verified status](../README.md#earlier-verification-december-23-2026) and [exact verification record](../checkpoints/PG-VERIFY-0002.md). At 2f672d1, 18/18 fixed offline checks passed on Windows and ordinary development Linux; the previously logged direct Windows unit run was 135/135 before the added timeout regression. The exact fixed-suite deadline was extended from 180 to 600 seconds; all other gates and guest bounds were unchanged. These are engineering regression results. The [first read-only guest pilot](../checkpoints/PG-VM-0003.md) is separate from [resource qualification preparation](../checkpoints/PG-VM-0006.md), which stopped before launch. No new dependency lock, performance, broad isolation or independent research sample is implied.

### Fixed benign Debian guest pilot (December 23, 2026)

The [fresh guest trial](../checkpoints/PG-VM-0007.md) is a separate result, not a rerun of the Windows/Linux regression gates. On the disposable Debian 13 guest (Linux 6.12.117+deb13-amd64), the exact previously frozen probe ran non-root from verified read-only media. Its positive fixed 37-byte round trip completed, four child process-limit values were read back, and the scratch path was absent upon cleanup. Two independent manual reconstructions of the 1,603-byte console envelope (including newline) matched the displayed canonical receipt digest and passed the host validator as review-only. The disposable clone was shut down and removed; the checked baseline and static image hashes were unchanged. The exact media/probe identities, observed categories, validation and limitations are recorded in that checkpoint. No authenticated transport, limit-enforcement test, general trace capture or broader containment was established.

### Fixed regular-file boundary negative control (December 23, 2026)

The [separate negative-control checkpoint](../checkpoints/PG-VM-0008.md) freezes the module and test hashes on base eca2f88. Its 11 focused tests passed on Windows and independently on ordinary non-root Linux 6.18.64 x86_64/Python 3.12.16 (0.278 seconds); the Windows and Linux full fixed gates both passed 18/18, including the unit suite. Exact candidate hashes were unchanged before and after verification on both platforms. In ordinary Linux and separately in the disposable Debian guest, the fixed 4,096-byte regular file remained unchanged after a one-byte write was denied with `EFBIG`. The guest's 1,242-byte displayed receipt including newline was independently reconstructed twice; the canonical digest matched the ordinary Linux result and the displayed guest value. That consistency check does not establish source identity, freshness, authenticated transport or run binding. Clean guest teardown preserved the checked base disk, current ISO and prior ISO. No other process-limit enforcement, timeout, general trace export, performance effect or containment was established.

### Staged SQLite development workflow (December 23, 2026 UTC)

The [predeclared two-worker/direct comparison](../checkpoints/PG-REAL-0006.md) freezes source, protocol and oracle before comparator evaluation at 6927dd2c82b50beaaea99d70216b1b6e7e13084d. Ordinary cloud Linux 6.18.64 x86_64/Python 3.12.16/SQLite 3.55.0: 12/12 focused tests and 18/18 full fixed offline gates passed; exact code and fixture hashes matched before and after verification. The first adapter invocation stopped before scoring due to differing finding array order; unique-ID alignment only was corrected, without changing predictions, detectors or labels. The corrected run and independent reviewer rerun matched all 42 verdict and evidence endpoints for both methods (18 adjudicable, 24 expected inconclusive). Three actual runs and four replay-only projections belong to a single self-authored development family. A verified fresh replacement bundle import at 8226b4a6a6e878c3bd796d5dcea3b7dc00f50c78 again passed 12/12 focused tests and 18/18 full gates on ordinary Linux. The original Windows laptop imported the same tip by verified fast-forward: Python 3.11.9/SQLite 3.45.1, fresh actual comparison 42/42 verdict and evidence endpoints for both methods (18 adjudicable, 24 expected inconclusive, all paired agreements), 12/12 focused tests and 18/18 fixed gates passed. Reviewed Git code blobs and exact Windows source/oracle bytes matched before and after verification. Reproduce with `python -B -m purposeguard.sqlite_staged_benchmark`; raw synthetic result records were retained privately outside the project: Linux 49,981 bytes SHA-256 c8dcf72afcf86a457a325bdcb8b4688866dec94b679f4982430b2fa3e33be1ee; Windows 51,769 bytes SHA-256 d4833b5401bd720c0cd6a3cbc7c42930cc8fb3b8564c7e8d67db1f7bc2c0164c. Neither platform rerun constitutes independent holdout, overhead or isolation measurement.

### Windows reproduction and release verification (December 24, 2026)

See [PG-VERIFY-0003](../checkpoints/PG-VERIFY-0003.md) for the exact restored revision, release checks, independent hard-test results, separately sealed H1 and journal reproductions, and actual offline browser viewports. Windows correctness-only audit check passed; primary Linux timing and guest observations were not repeated or replaced.
