# Runbook: from hold-all to certified automated release (one scope)

**Goal.** Move one scope from "every clean change is held" to "clean changes are eligible", with evidence a
verifier, an auditor or a customer can check. **Order of trust:** `readiness` is a preflight; only `gate`,
running in the protected deployment job after cosign has verified every attestation, can return ELIGIBLE,
and only for the artifact digest it just evaluated. Any failure or unknown is HOLD.

**Recommendation.** Run in **shadow mode** first: the gate decides and logs, reviewers keep release authority.
Enable automatic release only after the six acceptance tests below pass in protected CI and again in shadow
mode on real build records, and after the team has shown it finishes sampled audits on time.

All commands: `python evidence/gaf_evidence.py <command>` (modules in `evidence/gafev/`). `python
tests/test_evidence.py` runs every step on synthetic scopes, including the six acceptance groups.

---

## Architecture (modular monolith, offline CLI)

| Module | Owns | Never does |
|---|---|---|
| `plan` | frozen plan (`plan_id`), attempts registry, budgets, approvals | edits a frozen plan |
| `labels` | the 20/12/12 label-quality sample, dual annotation | feeds certification counts |
| `ledger` | intake of certification positives | accepts audit-stream, benchmark, fixing-commit or label-audit rows |
| `certify` | certification, the immutable report and its statement | writes status into a report |
| `monitor` | exact operating characteristics, threshold design, the status log | edits a report |
| `gate` | readiness preflight, the deployment decision, scan records | trusts a flag or a synthetic record |
| `detectors` | SARIF intake, rule-change checks | infers a new detector's recall from old findings |

Records that bind the release (each signed by its own identity with cosign):

| Record | Signed by | Binds |
|---|---|---|
| `plan.json` (`plan_id`) | committed, never edited | scope, detectors and crosswalk (rule digest), budgets, sampling design, method, fixed sizes, attempt, error spent, monitor thresholds, identities |
| `validation_report.json` | evaluation identity | `plan_id`, counts for every class, hashes of the accepted ledger, intake summary and label audit; statement subject = the report's bytes |
| `approval.json` (`approval_id`) | a plan approver (not the evaluation identity) | `plan_id`, `report_id` and the report's bytes |
| `status.jsonl` | evaluation identity | hash-chained entries with sequence numbers, applied event ids, alarms, and a freshness deadline |
| scan record (per artifact) | scan job identity | artifact digest, approval, report, rule, detectors, findings; build provenance if a source scan |

---

## Steps

1. **Design the monitor and budgets (before freezing).** Decide the false-alarm limit you accept for the whole
   scope over a stated period (your call; the example uses 5% over 5,000 observed weaknesses per class), then
   `monitor-design --policy scope.json --scope-limit 0.05 --horizon 5000 --attempts 2 --write`. It splits the
   limit across classes and attempts and picks each class's threshold exactly (example: 7.07 and 7.52; drift to
   4β caught after 746 and 497 observed weaknesses on average). Budgets: `budgets --reviewed ... --count ...`.
2. **Freeze.** `freeze --policy scope.json --out plan.json --registry attempts.jsonl`. Refuses an empty exposure
   rationale, a sampling design that is not a census or an equal-probability random review, missing signer
   identities, approvers who are also the evaluation identity, generator or tuner, and an attempt number that is
   not above every earlier attempt (no reused attempt ids, no reset of error spending).
3. **Label quality.** `blind-sample` then `agreement` (two annotators, adjudicator; `ANNOTATION_GUIDE.md`). This
   sample measures label quality only.
4. **Collect certification positives.** While every clean change is held, review every in-scope change blind to
   the scan (census, inclusion probability 1). After eligibility, use a uniform random review of **all** changes
   at a declared probability. Never certify from the audit stream: every catch is observed but misses only at
   rate ρ, so a 20% miss rate would read as 1.2%. Ledger columns: `arrival, scope_id, change_id, task_family, cwe,
   source, blind, confirmed, entry_record, inclusion_prob, scanned_sha256, tested_sha256, matched_block, any_block,
   code_file` (+ `findings`, `det_<detector>`).
5. **Intake.** `intake --plan plan.json --ledger ledger.csv --out intake/ --registry attempts.jsonl` rejects: other
   scopes, classes outside H, rows that arrived before the plan was frozen, unconfirmed or non-blind rows,
   non-certifying sources, unverified sampling (no entry record, or another inclusion probability), scanned ≠
   tested, missing code (no duplicate check possible), positives used by an earlier attempt, a second positive
   from a task family, and near-duplicates.
6. **Certify.** `certify --plan plan.json --ledger intake/ledger.accepted.csv --intake-summary intake/intake_summary.json
   --label-audit agreement.json --registry attempts.jsonl --out rep/`. Refuses unresolved label audits, a ledger
   that differs from intake's, fallback without every detector's counts, and a second look at a fixed sample.
   The evaluation identity signs `rep/validation_report.statement.json` (subject = the report's bytes).
7. **Approve.** `approve --plan plan.json --report rep/validation_report.json --approver release-approver --ledger ...
   --intake-summary ... --label-audit ... --out approval.json`. Verifies every hash on use and that a clean change
   would be eligible; writes `approval.statement.json` for the approver to sign. The plan file is not touched.
8. **Monitor.** Every audit event (`event_id, time, scope_id, cwe, outcome` = caught or audited_miss) goes through
   `monitor --plan plan.json --approval approval.json --status status.jsonl --events events.csv` at least once per
   freshness window (default 24 h). Events apply once (replays change nothing); a crash leaves the previous status;
   one alarm in any mandatory class holds the whole scope. The evaluation identity signs `status.statement.json`.
9. **Preflight.** `readiness --plan ... --approval ... --report ... --report-statement ... --ledger ... --intake-summary
   ... --label-audit ... --status ... --eligible-per-week W --capacity-hours C`. Missing OPA fails it.
10. **Deploy.** In the protected job: `evidence/deploy/verify_and_gate.sh` (cosign verifies the report, approval,
    status, scan record and, for a source scan, the build provenance against the identities in the plan; then
    `gate` decides in Python and Rego, requires equal decisions and reason codes, and logs artifact, approval,
    status version, policy versions, decision and reasons). Deploy only the digest just evaluated.

**Recovery after an alarm:** a new plan with a higher attempt (spending α·2^-j), fresh positives (earlier
attempts' positives are rejected), a new report, and an approval dated after the alarm. The gate refuses the
alarmed approval forever, any status older than one it has seen, and any approval older than the scope's last alarm.

---

## The six acceptance tests (all in `tests/test_evidence.py`; repeat in shadow mode)

| Owner | Test | Required result |
|---|---|---|
| Release engineering | Identity and binding | HOLD if an envelope is unsigned, the signer is wrong, the report belongs to another plan, the ledger changed, the candidate differs from the signed scan record, or a source scan lacks build provenance. A bare `--signature-verified` flag no longer exists |
| Platform engineering | Policy parity | Python and Rego agree on decisions **and** reason codes (13 reference + 300 random cases); missing OPA, an OPA failure, a timeout, an undefined result or a reason-code mismatch is HOLD |
| Evaluation lead | Sampling and labels | intake rejects unverified sampling, reused task families, missing code, audit-stream and label-audit rows; certify needs a resolved label audit with a defined kappa |
| Evaluation lead | Certification attempts | totals for every class (zero included); per-detector inputs for fallback; one look per fixed sample; no reused attempt ids or reset of error spending |
| Operations | Revocation and recovery | replay changes nothing; a crash before commit leaves the status as it was; stale status holds; one mandatory-class alarm holds the scope; neither a rolled-back status nor the older approval with a clean log restores it; a new attempt approved after the alarm does |
| Security engineering | Rule changes | implementation, version, rule-pack or filter changes do not inherit and cannot be re-scored from stored findings; an added OR detector inherits only when the old implementation identity is retained; a newly excluded rule is re-scored (and loses credit) |

`rule_current.json` and `rule_plus_codeql.json` bind the active
`gate_implementation_digest`. Update both manifests whenever the adapter or
its decision logic changes. A missing, invalid or changed implementation
identity prevents automatic inheritance and re-scoring. The historical paper
adapter and the hardened adapter have different identities and require
separate validation evidence.

---

## Monitor operating characteristics (exact; `eval/monitor_oc.py`)

One class, ρ = β = 5%, observed weaknesses counted from a zero score:

| α_a (threshold ln 1/α_a) | False alarm by 1,000 at q = β | by 5,000 | by 5,000 at q = β/2 | Drift to 20%: mean / median / 90th pct |
|---|---|---|---|---|
| 5% | 16.7% | 62.4% | 16.4% | 279 / 216 / 567 |
| 1% | 2.7% | 15.4% | 1.0% | 446 / 363 / 856 |
| 0.1% | 0.20% | 1.56% | 0.02% | 687 / 588 / 1,240 |

These match the architecture review's independent recurrence digit for digit, and an independent forward recursion
to within 10⁻¹⁵. Choose the limit first, then let `monitor-design` choose the threshold.

---

## Single points of failure for a small team

1. **Separation of duties.** Four identities must differ: generator/tuner, evaluation (signs reports and status),
   approver (signs approvals), scan job (signs records); plus two annotators and an adjudicator. `freeze` refuses
   overlaps it can see.
2. **The protected job and its gate state.** If untrusted code can edit the deployment job or the gate's state
   file, every check above can be bypassed. Use protected branches and environments; keep `GATE_STATE` where only
   that job writes (for example an object-locked bucket).
3. **Keys.** Keyless Sigstore signing bound to each identity's OIDC subject; the plan pins identity and issuer.
4. **Review and audit capacity** is the throughput limit for certification and monitoring; readiness checks it.
5. **Freshness.** A monitor that stops running makes the status stale within its window, and the gate then holds.
   Alert on it.
6. **Scope drift.** A model upgrade or a new repository family is a new scope.
7. **Per-task versus per-change claims.** Certification counts one positive per task family. A claim per released
   change needs the change-to-task weighting to be representative, and an overall limit needs bounds for every
   class plus all others combined (`prevalence_ucl.outside_H`).
