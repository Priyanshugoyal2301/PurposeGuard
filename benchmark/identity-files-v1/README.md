# Measured selection: two versions of one component

This example checks files without running them. Two equal-length component files differ by one character, `A` versus `B`. Both can be supplied alongside the **same** declaration of component version `1.0`. Seven file digests in `identity.json` describe the first selection. File names come from the command, not the identity document.

Run from the repository root (one line, including on Windows):

```text
python -B -m purposeguard identity-files --identity benchmark/identity-files-v1/identity.json --component benchmark/identity-files-v1/component-v1.txt --contract benchmark/identity-files-v1/contract.json --workflow benchmark/identity-files-v1/workflow.txt --evaluator benchmark/identity-files-v1/evaluator.txt --environment benchmark/identity-files-v1/environment.txt --dependency helper-a benchmark/identity-files-v1/helper-a.txt --dependency helper-b benchmark/identity-files-v1/helper-b.txt
```

| Selection | Expected result |
| --- | --- |
| Command as written | Exit 0, `match`, seven checked fields, no mismatches. |
| Substitute only `component-v2.txt` for `component-v1.txt` | Exit 1, `mismatch`; only `component.artifact_sha256` differs. Same version label and file length do not establish identical bytes. |
| Omit the final `--dependency helper-b ...` pair | Exit 2, invalid request; no partial match report. |

## Fixture facts

`contract.json` is the repository's self-authored synthetic preview contract. All other selected artifacts are inert text. The evaluator and environment descriptors are **not** measurements of the installed evaluator or the computer. The precise bytes of the data files and identity JSON are preserved with this directory's `.gitattributes`. These hashes are for reproduction, not authentication.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `identity.json` | 1076 | `9ae7deb3be1743f4b3aaa34588a8346ab7d238476d3433b7f4e73f4ace55d533` |
| `component-v1.txt` | 61 | `a2f6500a741a2ec5a101b750d2e0e0a3f8dd37d8cd25fb2873cfd17e84dcf247` |
| `component-v2.txt` | 61 | `059da17f9ee01ae789e5586c535832d813b07233b4ed7756b702ddebd1617d99` |
| `contract.json` | 623 | `f85e418b87f42bcb32c49c62948fe1a1b2cc464f884e9453ccd1f0f971763fd1` |
| `workflow.txt` | 78 | `de8c27317b6b3ebd948adfd6e3ce7ff04b34916ab913b2f0dfda3ee3207e7cbd` |
| `evaluator.txt` | 63 | `7f4946c2327ceb34367d04736f097fee0887ed3718310c37b2e2a7729bc5b577` |
| `environment.txt` | 73 | `a5423efbcc05c1d85e6af5f9594a91adfdbbab5133510d9849b23997c7088a46` |
| `helper-a.txt` | 53 | `d51255202dc35adc95a77edcea072732823b29fee4874e2486fb32ba6e406729` |
| `helper-b.txt` | 53 | `5fc315b262efd0ad88bc98ee3654ee98fda6e36278d4f414cf277045924562b0` |

A match describes only the selected bytes against this supplied manifest. If both a file and its declaration are changed consistently, that alone cannot prove provenance. The check does not discover missing dependencies, authenticate a publisher, prove these inputs were used in a recorded run, or declare a component safe. A mismatch means a declared digest did not match, not that an update was malicious. This is a self-authored correctness fixture, not a new research benchmark.
