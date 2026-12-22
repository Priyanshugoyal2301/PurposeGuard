# Next independent evaluation: candidate workload cohort and related-work expansion

**Planning only, not a completed experiment.** Do not download or execute these libraries in the laptop or general development cloud. First separately authorize and independently qualify a disposable guest/controller. Review selected releases, license, artifact identity, full declared dependency closure and implementation ancestry before freezing evaluation. Existing application-wrapper pilots are not automatically an independent holdout.

## Candidate reviewed benign families

| Upstream family | Candidate task and predeclared functional check |
|---|---|
| pypdf | Self-authored two-page benign PDF containing only "PurposeGuard alpha" and "PurposeGuard beta"; use the documented text extraction API and compare exact ordered page text after agreed trailing-whitespace normalization. Preview reads the designated fixture without export; export creates one scoped local text output. [Official API](https://pypdf.readthedocs.io/en/stable/user/extract-text.html), [license](https://github.com/py-pdf/pypdf/blob/main/LICENSE). |
| python-dateutil | Parse self-authored ISO 8601 strings `2024-02-29T23:59:00+05:30` and `2024-03-01T00:01:00-04:00` in memory and normalize to UTC: `2024-02-29T18:29:00+00:00`, `2024-03-01T04:01:00+00:00`. Pure parser workflow returns values, no file or network expected, therefore no eligible file-path witness is claimed. [Official parser documentation](https://dateutil.readthedocs.io/en/stable/parser.html), [license](https://github.com/dateutil/dateutil/blob/master/LICENSE). |

The proposed projects are separately maintained but independence and dependency overlap must be reviewed, not assumed. Group every version/variant, preview/export pair, and repeat by dependency lineage and harness ancestry. Exclude shared development templates and overlapping ancestors from a held-out claim. Freeze exact artifact and fixture bytes, reviewed contract, workload and expected functional results before execution. Separate functional oracle from detector inputs, distinguish application wrapper evidence from actual library behavior and OS-wide observations, and give PurposeGuard and B2 identical roles/events/health/policy with equivalent witness and limitation reporting. Keep unsupported operations inconclusive and retain null or tied results.

## Additional primary related-work candidates (not tested comparators)

- Huang et al., *DONAPI: Malicious NPM Packages Detector using Behavior Sequence Knowledge Mapping*, USENIX Security 2024, pp. 3765–3782. [Official proceedings](https://www.usenix.org/conference/usenixsecurity24/presentation/huang-cheng). Its static and runtime behavior-sequence analysis and incomplete extraction discussion motivate scope and coverage reporting. PurposeGuard does not replicate npm malware classification or compare its detection rate.
- Hassanshahi et al., *Macaron: A Logic-based Framework for Software Supply Chain Security Assurance*, ACM SCORED 2023, [DOI 10.1145/3605770.3625213](https://doi.org/10.1145/3605770.3625213). Checks build provenance-derived properties for components and dependencies. Complements observed-task replay; our declared identity match does not authenticate artifact origin.
- Kalu et al., *Why Johnny Adopts Identity-Based Software Signing: A Usability Case Study of Sigstore*, USENIX Security 2026, pp. 5433–5452. [Official proceedings](https://www.usenix.org/conference/usenixsecurity26/presentation/kalu). The study motivates research on how engineers integrate assurance tooling into workflows. It does not establish that PurposeGuard improves review accuracy or time. A human study would require separate institutional determination/consent.

These add to the targeted related-work scan, not a systematic literature review. The fair equal-input comparator is an in-house B2, not any named prior tool.

## Environment decision

Preferred: a college-managed separate disposable Linux guest, if available and independently verified by the operator. Alternatives: separately approved local VM setup with verified controls; stay offline if neither is qualified. Use [NIST SP 800-125](https://csrc.nist.gov/pubs/sp/800/125/final) as virtualization-control background. Read-only executable discovery on the laptop is not proof of VM capability; the general development cloud and ordinary WSL have not been independently checked as analysis sandboxes. No enrollment, provisioning, OS changes, downloads or package execution occurred.
