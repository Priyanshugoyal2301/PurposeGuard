# PG-REAL-0004: pinned public-data projection, executed and replayed locally

Protocol, public source attribution and 77-byte factual projection are in
[benchmark/usgs-geojson](../benchmark/usgs-geojson/PROTOCOL.md). They and
the expected endpoint verdicts were committed before comparison
(`388b0c2`). The fixed SHA-256 and independent USGS event reference verify
the chosen historical event ID and magnitude 9.5. Only selected public
facts, not the full upstream GeoJSON object, are retained.

Run from the repository root:
```bash
python -B -m purposeguard.geojson_trial --input benchmark/usgs-geojson/valdivia-feature.json --sha256 663006554aa422dbe66ec548b37dc0716f87e721b2950366bba333b6f1898b8e --workflow preview
python -B -m purposeguard.geojson_trial --input benchmark/usgs-geojson/valdivia-feature.json --sha256 663006554aa422dbe66ec548b37dc0716f87e721b2950366bba333b6f1898b8e --workflow export
python -B -m purposeguard.geojson_benchmark
python -B -m unittest discover -s tests -q
```

Preview actually read the pinned local bytes without generating output.
Export read the same bytes and wrote an ephemeral JSON summary with the
expected factual fields; output was independently read back. Both
completed with no network in the workload. No raw upstream response or
host-specific path enters the outputs.

| Recorded trace and replay policy | Authorization | Possible dependency |
|---|---|---|
| Preview, deny output | Inconclusive | Inconclusive |
| Export, allow output | Conforms | Conforms |
| Identical export trace, counterfactual deny | Violation | Violation |

The final row reuses the same export observation, not a third execution
or an attack. The reference matcher and PurposeGuard received identical
event, role, health and contract facts; both matched all six predeclared
endpoint verdicts. Exact byte dependency is unscored. The fixture check
is part of the wrapper's successful-run gate, so this is a prevalidated
functional demonstration, not blind evaluation. Explicit application
observations do not establish complete system activity, OS-level collection,
or independent real-workload generalization. The next step for research
is a broader independently sourced workload cohort with frozen protocols
and separate fixture validation, not a claim of an advantage.
