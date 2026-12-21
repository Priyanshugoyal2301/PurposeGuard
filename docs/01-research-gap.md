# PurposeGuard: Research gap and prior art

## Verdict
This is a credible major project if it is scoped as an experiment in developer review, not sold as a novel malware scanner. Main risk: comparable rules already implement the same decision logic. The prototype should test whether explicit workflow contracts improve review accuracy, evidence quality, or effort; no novelty, market demand, or publication outcome is established.

## Prior art and competitors
| Primary source | Established capability | What to test rather than claim |
| --- | --- | --- |
| [CamQuery, ACM CCS 2018, sections 5.1 and 7](https://camflow.org/publications/ccs-2018.pdf) | Runtime provenance queries, label-based data-loss checks and graph path constraints; discusses false positives from inferred dependencies. | Whether a versioned application workflow contract improves a package-review result compared with equivalent graph rules. |
| [Linux Provenance Modules, USENIX Security 2015](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/bates) | Provenance-based data loss prevention. | Source-to-destination policy checking is established. Do not claim invention. |
| [Enforcing Purpose of Use via Workflows, WPES 2009](https://crysp.uwaterloo.ca/mprime/WPES2009.pdf) | Models purpose in workflow-based access policies. | Explicit workflow purpose is not novel. Test how it is applied and explained in dependency assessment. |
| [OpenSSF Package Analysis](https://github.com/ossf/package-analysis) | Static and dynamic package behavior collection. | Running packages and collecting events is prior art; focus on evaluating an explicit integration workflow. |
| [Packj audit documentation](https://github.com/ossillate-inc/packj/blob/main/packj/audit/README.md) | Package audit with an optional dynamic trace. | Do not claim dynamic package auditing is new. |
| [Datadog GuardDog](https://docs.datadoghq.com/integrations/guarddog/) | Package risk scanning and dependency-oriented review. | Adjacent tool for candidate dependency evaluation, not evidence that the market lacks task-specific review. |

This is a targeted prior-art scan, not a systematic review. Before submission, log search queries/dates and screen backward and forward citations for every closest paper. Compare unit of analysis, policy source, supported evidence, fallback under missing observations, and evaluation. Mark undocumented capabilities as unknown.

## Candidate contribution
A reproducible review artifact for a developer who wants to assess a Python component in a specific task. It binds a workflow and contract to an observed run and separates direct evidence, possible dependency, and insufficient evidence. The evaluation asks:
1. Does workflow context improve decisions over activity-only rules?
2. Given identical events, labels, declarations and graph input, does the contract approach improve decisions over a strong provenance baseline? If not, measure authoring or review quality separately.
3. Can the tool abstain on unidentifiable content flow without masking supported violations?
4. What latency and memory costs does this add?

Keep the submitted title unchanged. State the tested scope: benign self-authored fixtures, offline analysis first, controlled runs later, no inference of developer intent, no arbitrary package execution, no safety guarantee. Say “compared with the implemented context-matched baseline,” not “outperforms CamQuery” unless actually evaluated against CamQuery.
