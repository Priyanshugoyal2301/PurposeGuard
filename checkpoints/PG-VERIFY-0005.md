# PG-VERIFY-0005: Original Windows restoration and independent regression

The original Windows project received the 30 cloud commits from public base `516ac332c6952bdb1145f7620f76160251e110a5` by verified Git bundle and normal fast-forward to exact `8e3242ba7c62bb32f1b88530cfb728e81f8b5085`. The existing checkout was clean before and after; nothing was overwritten outside the tracked repository. The private archive and its bundle were checksum-verified before import.

## Actual Windows gates

Windows Python 3.11.9, jsonschema 4.26.0. The full `python -B -m purposeguard.verify_release` run returned exit 0 and all 20/20 checks passed. Separate discovery counted 494 unit tests; the verifier requires exactly the two named Linux-only parent skips and verified their identities, so 492 applicable tests passed and two were skipped for the documented platform constraint. No unexpected skips.

Independent final hard review of the restored exact commit: 11/11 groups, 34 actual public CLI invocations (36.12 seconds) with no skips or blockers. It confirmed nine pinned identity fixture content hashes and the one-byte component change; exact identity-file outputs and replay receipt recomputation; observed violation vs partial inconclusive; changed component with no replay receipt; redacted malformed and duplicate selections; comparison JSON/HTML parity; and actual new-file-only output. A separate fresh benign invalid-schema development run exported 62 bytes, confirmed the known content hash and the two reads/one write observations, and P/B2 labels and witnesses agreed. This was not a rerun of the frozen primary measurement.

The source-kit CLI generated and checked a Windows archive of 1,550,574 bytes, SHA-256 `3a318a34a1460c05a2a889bc8148177a4bd13cdd887a9570c4836b29cd8c6e83`. Independent checks matched all 313 allowed source file bytes from the actual Windows checkout, 314 ZIP members including MANIFEST, valid CRCs. The Windows archive's byte digest is not the Linux archive's digest. This result covers the exact restored code and inventory; the subsequent verification-only checkpoint is not automatically added to that pinned allowlist.

## Actual browser checks

Independent headless Microsoft Edge 159.0.4402.78 opened both locally generated offline reports from the restored commit at 390x800 and 1280x800 CSS-pixel viewports. All four viewport checks had no horizontal overflow, and panels stacked on narrow view and aligned on wide view. In the schema view, all 12 witness links received Tab focus with a visible 3px outline, and Enter resolved all three unique witness targets. In the comparison view, all three navigation links received Tab focus and Enter resolved coverage/findings/inputs; Space toggled details. Unique DOM IDs and one main landmark per page, no active scripts/external assets and no external page network requests observed. Isolated browser profile was closed and its transient files removed. No screen-reader or physical mobile-device coverage claim.

## Privacy and scope

Independent read-only history review: 30 linear commits, 56 intended changed paths and 111 distinct text blobs. No intermediate-only files, deletes, symlinks, binary/VM archives, raw private receipts, unrelated project files, obvious credential indicators or private user paths were identified in the reviewed outgoing versions and commit messages. The working tree was clean and diff whitespace checks passed. This review is scope-limited, not a proof that no secret could exist.

No VM was booted or changed. The ordinary-Linux emergency guardian observation remains a surrogate, not a live Windows or running-VM qualification result. Full containment, authenticated execution binding and production readiness remain open.
