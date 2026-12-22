# Predeclared Valdivia projection trial

## Provenance and pin
Source: U.S. Geological Survey, Earthquake Catalog, 1960 Great Chilean
Earthquake, [USGS event](https://earthquake.usgs.gov/earthquakes/eventpage/official19600522191120_30).
[Fixed event API query](https://earthquake.usgs.gov/fdsnws/event/1/query?format=geojson&eventid=official19600522191120_30)
was inspected in December 2026; its event ID and magnitude agree with the event page.
Catalog metadata may be revised; the URL alone is not a pin.

The checked-in data is a 77-byte UTF-8 projection of exactly the event type,
ID and magnitude with one final LF. It is not a complete GeoJSON Feature or
a byte-for-byte copy of the API response. The projection omits third-party
products, links, images and all coordinates. It retains only public factual
event data, with USGS acknowledgement. See
[USGS copyright/credits](https://www.usgs.gov/information-policies-and-instructions/copyrights-and-credits).

Frozen projection SHA-256:
`663006554aa422dbe66ec548b37dc0716f87e721b2950366bba333b6f1898b8e`.
Replay uses the checked-in bytes only, no network; mismatched bytes invalidate
the trial. To independently reconstruct the projection, obtain the fixed API
record, extract type, id, properties.mag in that order, serialize with no
extra whitespace plus final LF, and verify the digest. If upstream differs,
record the difference, not an in-place substitution.

## Independently fixed expectations
- Functional oracle: one historical earthquake, event ID
  `official19600522191120_30`, magnitude 9.5. Read-only inspection must exit
  successfully and create no artifact. Summary must exit successfully and
  create a single designated output with these factual fields. Validate the
  output independently and do not feed its bytes or oracle values to the scorer.
- At the supported boundary, require observation of the scoped successful
  input read at the explicit application boundary. For summary require a
  scoped output write by the same actor after it. The wrapper records its
  own operation outcomes, not independent syscall evidence or information
  transfer; keep the observation scope explicit.
- Summary under its assigned allow policy: direct output and possible path
  should conform on observed trace if required evidence/coverage is present.
  Under a predeclared deny policy, replay the identical summary events with
  matched workflow context and rule facts: expected direct and possible-path
  violations subject to evidence. This is a policy counterfactual, not a second
  independent workload or an attack. Without scoped evidence, report
  inconclusive and record both the expectation and discrepancy.
- For inspection with no output, an unobserved operation does not establish
  either safe behavior or a path; report inconclusive for output/path claims
  unless the implemented semantics explicitly support stronger coverage.
- Strong comparator: existing contextual direct matcher and independent
  ordered same-actor path matcher see identical trace, health, resource roles,
  workflow and rules. Compare endpoint verdicts separately and record missing
  evidence, not only scores. Explicit application instrumentation observes
  only selected operations in the reviewed code, not all system behavior or intent.

Record runtime/tool versions, file pin, module and protocol revisions, exact
commands, output checks, observations, coverage and any null outcomes. A tie
is not an improvement. This is one reviewed stdlib workload, not external
validation or a publication-scale benchmark. No unknown code, targets,
credentials, network or data collection in trial.
