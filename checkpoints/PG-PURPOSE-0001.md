# PG-PURPOSE-0001: explicit purpose intake

Frozen expectations in [purpose-intake-v1](../benchmark/purpose-intake-v1/PROTOCOL.md). The CLI uses fixed task descriptions and resource roles, allows explicit read/write decisions, and requires a declared review flag. Suggestions never set the actual decision. If either choice is unknown or review not declared, output is a checklist and contract is null. Successful CLI exit may mean checklist only, not authorization.

```shell
python -B -m purposeguard.purpose_intake --task preview --read allow --write deny --reviewed
python -B -m purposeguard.purpose_intake --task export --read allow --write allow --reviewed
python -B -m purposeguard.purpose_intake --task preview --read allow --write unknown
```

All 36 fixed combinations independently checked: 8 v1-validated direct-only contracts preserve explicit choices, 28 produce checklist only. Actual benign document trace replay with a reviewed explicit deny finds the supported write violation. All 79 integrated Windows tests passed at 84f4074. Independent CLI QA confirms preview/export contracts and refusal to compile unreviewed or unknown choices. The review flag is a self-declared demo choice, not authenticated approval; the tool does not infer purpose from code or execute unknown packages. Unknown purpose is distinct from inconclusive replay evidence.
