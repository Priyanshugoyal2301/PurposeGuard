# PG-REAL-0003: an executed document-manifest workflow

Run from the checkout root:

```bash
python -B -m purposeguard.document_trial --workflow preview
python -B -m purposeguard.document_trial --workflow export
python -B -m unittest discover -s tests -p test_document_trial.py
```

The preview performed two successful local file reads and created no
artifact. The export performed two reads and one successful write and
produced the expected JSON metadata: garden 2 lines/6 words, reading 3
lines/9 words. The hand-counted oracle is separate from the count logic.
Independent QA inspected the temporary artifact, verified manifest/trace
agreement and confirmed that a standalone replay produced the same report.
Source text was not emitted. Output was temporary, not a downloadable
export. A follow-up review found that setup and replay failures could escape
the CLI; the redacted error and exit status 2 are covered by regressions.

This is actual local execution on original representative fixtures, not an
external or held-out workload. The wrapper observes only explicit
application operations, not fixture provisioning, read-back by the oracle,
other process activity, or exact byte flow. No dependency dispatch, network
access or new runtime dependency is needed.
