# Assessment lifecycle: purpose intake, isolation, and updates

## Purpose is a reviewed claim

Start with the developer's stated task, intended output, named resource roles, permitted operations, explicit restrictions and unknowns. Documentation, package metadata or manifest permissions may suggest draft rules with source and rationale; they do not establish that an action is authorized. Before replay, a reviewer confirms the workflow-specific contract. AI may assist drafting but cannot decide a verdict. Unknown scope remains uncovered; do not silently allow or allege malicious intent.

For a reviewed document library, preview permits reading its designated input, export permits writing its designated output. For a future APK photo-crop workflow, a reviewer could authorize the selected image and local output; network permission alone establishes neither intent nor authorization. APKs contain packaged resources and compiled code, not necessarily original sources. The [Android manifest](https://developer.android.com/guide/topics/manifest/manifest-intro) and [APK Analyzer](https://developer.android.com/studio/debug/apk-analyzer) illustrate possible metadata sources. Treat them as untrusted evidence. Android-specific capture is an extension, not implemented by this Python MVP. Do not run unknown applications or perform broad reverse engineering.

## Isolation first

Never directly execute unknown or potentially harmful packages on a developer host. The current fixtures are reviewed, benign and local; the controlled Python attempt sidecar is not a sandbox. A future approved test runner needs disposable VM isolation (no host personal folders or credentials, external networking disabled by default, bounded resources/runtime and reliable teardown). Export only allowlisted sanitized evidence. No live malicious samples, evasion, external targets or arbitrary package execution. Isolation is not an absolute guarantee. Network behavior is a separate future evidence class; test it only in an approved isolated lab with controlled fixtures/destinations, explicit permitted operations and coverage. Current firmware, system and network monitoring are unimplemented.

Microsoft's [Windows Sandbox documentation](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file) describes isolation configuration and network/shared-folder risks. It is an architectural reference, not a claim that the project's current Python child is isolated in a VM.

## Version-specific applicability

A prior assessment relates to the precise identified artifact and complete declared dependency closure, purpose contract, workflow, evaluator and environment. Changed hash, dependency, workflow, policy or evaluator must mark evidence stale; unknown identity must require reassessment. Matching declared snapshots is not authentication or proof that these were the inputs actually run. The future execution/CI integration must independently measure artifacts, verify complete dependency identity as feasible, bind them to the run and require reassessment on later substitutions or changes. [SLSA provenance](https://slsa.dev/spec/v1.2/provenance) is complementary to behavioral evidence; it identifies how artifacts were produced, not whether they conform to the intended purpose.

A limited assessment is never perpetual approval. Additional behaviors may be unobserved; preserve coverage and uncertainty and do not present a permanent safety certificate.

The complementary [measured file check](../checkpoints/PG-ID-0002.md) now checks SHA-256 for explicitly selected local files against the declared identity. A changed artifact can be detected even when its version label does not change. This is not automated dependency discovery, installed-environment measurement, authentication, or binding evidence to a supervised execution; those remain future qualification work.

The [integrated offline assessment record](../checkpoints/PG-ASSESS-0001.md) checks selected bytes and only then computes a receipt for supplied observations using the exact same captured contract, with consistent declared contract labels. A mismatch produces no replay receipt; a matching identity does not suppress violations or incomplete coverage. The component is not executed and the recorded observations are not bound to its runtime use.
