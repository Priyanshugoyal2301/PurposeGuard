# Reproduce the offline source kit

The kit is a snapshot of selected PurposeGuard source and research material, not a VM, an installer, or a safety certification. To see what the prototype actually reports, open `demo/PurposeGuard-Comparison-Dashboard.html` directly from an unpacked kit. The export, denied replay and incomplete replay all use the same fixed benign workflow.

## Build and check a kit

From the reviewed checkout, choose a new local output filename. This example writes into the current directory. The ZIP is not a kit member; keep it out of Git:

```sh
python -B -m purposeguard source-kit --out PurposeGuard-source.zip
python -B -m purposeguard source-kit --check PurposeGuard-source.zip
```

Check a received kit **from your own trusted checkout**, before unpacking or running anything from it. The check reads the archive without extracting it. It verifies the expected member names and that their stored bytes match the archive's own manifest; it does **not** compare all file contents to the checkout or authenticate their author. If an expected archive SHA-256 is available from a separate trusted source, compare it to the reported `archive_sha256` for exact byte identity. Only unpack and run a kit you built from reviewed sources or obtained through an independently trusted channel; a matching internal manifest alone is not enough. Different checkout bytes may produce different kit hashes. The historical 329-file kit belongs to its exact earlier packaging revision; use that matching trusted checkout to check it. The current inventory also includes the assessment-report implementation, tests and checkpoint.

## Re-run the regression checks

In an environment already provisioned with the version in `requirements-dev.txt`, run these from the unpacked kit root:

```sh
python -B -m unittest discover -s tests -q
python -B -m purposeguard.verify_release
```

The second command includes the unit suite and checks the fixed offline CLI examples. Compare per-check results, not the presence of a report alone. Platform-specific tests can be skipped; see the verification record for the platform on which a result was measured. Nothing here downloads an interpreter, copies installed packages, or provisions a VM. The files under `constraints/` record versions from two development environments; they are not a complete dependency lock or a wheel cache.

## What travels, and what stays behind

`source-kit-files.json` enumerates exact repository-relative member names in sorted order. It includes the catalog itself, the builder and its tests. There is no “include whatever else is in this directory” rule. A new source or fixture is not distributed until a maintainer reviews its path **and its contents**, updates the catalog and its integrity pin, and rechecks the kit.

Included: project source and tests, schemas, fixed fixtures, benchmark protocols and oracles, Git line-ending controls for pinned fixture bytes, version constraints, static sample reports, and project/checkpoint documentation. The ZIP at `benchmark/metadata-v1/inventory.zip` is the **217-byte, two-entry input fixture** used by the metadata tests, not a backup.

Excluded: Git history and configuration, agent instructions, virtual disks and images, environments, credentials, local workspace files, raw console captures, and run outputs. In particular, the historical Windows witness result and the manually transcribed guest receipt are not needed to repeat the regression suite. Historical notes retain their references to omitted artifacts and repository-only workflow instructions; those links are not promises that the files are in this kit.

A kit assembled from modified source can faithfully describe those modifications. Its checks do not authenticate the publisher, prove Git provenance, qualify isolation, or show that an arbitrary program is safe. Use a reviewed, stable checkout. Do not add private data to a selected source or document; an explicit filename list is not content redaction.

If an output creation or write fails, the command returns an error. A partial file may remain when the new file’s identity cannot be verified for safe cleanup; treat it as invalid and choose a fresh output path after inspection. Do not assume a file is usable just because it exists.
