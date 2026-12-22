# PurposeGuard: ten-minute project walkthrough (working draft)

## 1. Problem (one minute)

A third-party component may perform its advertised function but perform operations not authorized for one particular task. A generic alert that a file was written cannot tell whether the write was expected. The same export can be allowed under export policy and disallowed under a preview-style deny policy. The project makes the purpose declaration and evidence explicit rather than claiming it infers malicious intent.

## 2. Show the working dashboard (two minutes)

Open `demo/PurposeGuard-Comparison-Dashboard.html` from the project folder. Point to actual export allow and the same recorded export replayed under deny; both cards use evidence from the same captured execution. Preview is separately executed. Explain that a possible dependency is not verified byte transfer. Do not say the deny-policy replay ran a new forbidden export.

## 3. Show the end-to-end review (two minutes)

From the checkout, run:

```shell
python -m purposeguard review --task preview --read allow --write deny --reviewed
python -m purposeguard review --task export --read allow --write deny --reviewed
```

The first uses the compiled reviewer-declared contract and actually reads a fixed benign image. The second blocks the required denied write before the demo runs. Show `demo/PurposeGuard-Guided-Preview.html`, `demo/PurposeGuard-Guided-Export.html`, and `demo/PurposeGuard-Guided-Blocked.html`. A blocked CLI exit 0 is only a valid diagnostic, not approval. The gate is not security enforcement for arbitrary code.

## 4. Show why software updates require reassessment (one minute)

```shell
python -m purposeguard identity --prior benchmark/identity-v1/prior.json --candidate benchmark/identity-v1/candidate-same.json
python -m purposeguard identity --prior benchmark/identity-v1/prior.json --candidate benchmark/identity-v1/candidate-changed.json
```

Both candidates have the same declared version, but the changed file's bytes and hash differ. The first matches the declared scope only; the second demands reassessment. Incomplete dependency information is invalid. Production integration must independently measure and authenticate inputs and bind them to actual reviewed execution.

## 5. Security and observation limits (one minute)

The current Python observer records alias-tagged open attempts separately from actual wrapper outcomes:

```shell
python -m purposeguard observer open-only
python -m purposeguard observer missing
```

In both cases a read is not performed. It is not a sandbox or OS-wide monitor. No unknown package, APK or malware has been run. The isolation-readiness gate checks fabricated records only and never permits launch. Real isolated guest testing is a separate major-project gate.

## 6. Research results (two minutes)

The frozen synthetic and local fixture comparisons tied the strong equal-input contextual reference. The witness benchmark accepts multiple admissible event pairs and measured the two in-memory kernels only; the short cases and one larger no-pair case have different timing patterns. Do not claim superior detection or general performance.

```shell
python -m purposeguard verify --smoke-only
```

For full regression verification remove the flag. See exact platform, commit and result records in [reproducibility](11-reproducibility-record.md), [thesis draft](12-thesis-draft.md), and the checkpoint documents. Regression tests are not independent malware samples, nor a production release decision.

## 7. Finish (one minute)

Show the planned verified disposable guest, separately approved benign independent workload cohort, evidence and overhead measures, and final manuscript. Network and Android-specific capture remain future work. State current evidence honestly, ask for supervisor feedback on evaluation scope and rubric, and do not promise that any application is permanently safe.
