# PurposeGuard
**Submitted title:** PurposeGuard: Purpose-Aware Runtime Security Analysis of Third-Party Software Using Execution Provenance and Behavioral Contracts.

PurposeGuard is a defensive research prototype for checking whether a Python component's observed behavior conforms to a developer-declared task. It should help a reviewer see the relevant rule, evidence and uncertainty before deciding whether to integrate the component. A scoped finding does not establish that a package is safe or malicious.

## Read in this order
1. [Research gap and prior art](docs/01-research-gap.md)
2. [System architecture and milestones](docs/02-architecture.md)
3. [Benchmark and publication plan](docs/03-evaluation-publication.md)
4. [Product and development plan](docs/04-build-plan.md)
5. [Contract and fixture examples](docs/05-specification-examples.md)
6. [Repository agent instructions](AGENTS.md) and reusable skills in `.agents/skills/`.

**Status:** Research and planning only. No application, runner, results, or approved publication exists in this folder yet. The minor milestone is offline deterministic replay; major adds controlled Linux collection and a reviewable report.
