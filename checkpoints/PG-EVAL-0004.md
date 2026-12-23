# PG-EVAL-0004: lock the XML/PCM study before looking at predictions

**Completed:** protocol and independent label review. **Not completed:**
held-out execution, scoring, Windows verification, and publication.
The preregistration commit is `56dc2beda01efacce9d26a60403436e94f2e07d4`;
its parent `2f9efb3d6e0a485da389f3d20577e72e96e8b086` fixes the
production detector and contextual B2 implementation. Neither changed.
The [protocol](../benchmark/holdout-v1/PROTOCOL.md) sets two co-primary
metrics: strict balanced accuracy on adjudicable authorization cases and
exact verdict/evidence agreement by family. Predictions cannot be used
to revise these labels.

Two contributors separately authored fixed inputs and task specifications:
one checks links between two XML documents (including a broken reference
after two successful reads); one interleaves two tiny mono PCM inputs into
a stereo stream. The XML worker is present but unrun for this study; the WAV
worker is specified but not yet implemented. A separate reviewer reconstructed
the XML references, the exact PCM bytes and all 26 expected verdicts and
event witnesses before comparing the oracles. The six expected conforms,
nine expected violations and eleven expected inconclusives are **study
labels**, not observed detection results. The nine planned policy/coverage
views come from three planned executions in two benign families.

**Important negative control:** the declared-source split accepts 12
development groups and two held-out groups. If grouped by coarse single-actor
operation order instead, XML and PCM each collide with historical document
preview/export. Separate source design does not establish unseen event
topology or externally independent validation.

## Reproduce the static gate

From the repo root on Python 3.11/3.12 with the existing pinned environment:

```sh
python -B -m purposeguard.split_guard benchmark/holdout-v1/split.json
python -B -m unittest discover -s tests -p "test_holdout_freeze.py" -v
python -B -m unittest discover -s tests -q
python -B -m purposeguard.verify_release
```

The 13-entry asset pin list has SHA-256
`6fbd22aaa1b4325edc57b742590945020016629138779924dcf5b6c6a28aa4a7`.
The reviewer compared both family directories byte-for-byte with the
authors' originals, confirmed the 16 staged paths, and independently reran
the split check and all four metadata/integrity tests. These tests load
inert fixtures and metadata; they do not execute either new held-out task
or invoke a detector on held-out observations.

Before scoring, implement and review the fixed PCM and collection adapters,
run the three authorized benign tasks, independently check actual bytes,
statuses and cleanup, and release the sealed equal-input predictions from
both methods together. Keep all invalid runs/mismatches and avoid conflating
the XML domain failure with an infrastructure failure. Windows and guest
work, broad detection claims and PG-0006/PG-0007 closure remain pending.

**Checked on ordinary cloud Linux 6.18.64 x86_64, Python 3.12.16:** the
source registry passed, the shape negative controls rejected both collisions
as designed, four static tests passed, 174/174 repository unit tests passed,
and all 18 fixed release regression gates passed. The existing release suite
still exercises development fixtures only; this is not a score for the two
new families. No laptop, Windows VM, third-party software or live target was
used in this checkpoint.
