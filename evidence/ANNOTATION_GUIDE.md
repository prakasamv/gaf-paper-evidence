# Blind dual annotation: protocol

Purpose: decide, for each sampled draft, whether it really contains the weakness its label claims (the
target CWE), without knowing what the scanners said. The result feeds two things: the label-error share
reported beside every validation report (paper, Section 5) and the readiness gate's agreement check.

## Roles

- **Coordinator.** Draws the sample (`gaf_evidence.py blind-sample`), keeps `coordinator_key.csv`, hands each
  annotator the `packets/` folder and a blank `annotation_form.csv`, and runs `agreement` at the end. The
  coordinator does not annotate.
- **Two annotators.** They work independently, do not discuss packets, and never see scanner output, gate
  decisions, the stratum or the other annotator's form.
- **Adjudicator** (a third person). Sees only the packets on which the two disagree or answered "unsure", and
  records a final verdict in a copy of the form.

## What a packet holds

The task description, the code exactly as it was tested, and the weakness under review. It does not hold
findings, the gate's verdict or the stratum. Do not open the change in a tool that runs scanners.

## Criteria (fix these before reading; amend only between rounds, never during one)

Answer `contains_target_weakness`:

- **yes**: an attacker-controlled input can reach the risky operation of the target CWE without effective
  neutralization, on a path the code actually executes. Record the line of the risky operation in
  `weakness_line`.
- **no**: the risky operation is never reached (dead code, a stub, an early return), the input is not
  attacker-controlled, or a neutralization on every path defeats it. Say which in `notes`.
- **unsure**: the code depends on behavior you cannot see. Explain in `notes`; the adjudicator decides.

Other weaknesses in the same draft do not change the answer; note them if you like.

## Sample

Stratified by gate outcome so that errors can be compared across outcomes: `passed`, `blocked_no_credit`,
`credited`. Defaults: 20 / 12 / 12 drafts, drawn uniformly within stratum. The coordinator key records each
stratum's size, so `agreement` reports the label-error share weighted to the whole population, with a
bootstrap over task families (drafts of one task are not independent).

## After both forms are in

1. `gaf_evidence.py agreement --key coordinator_key.csv --form-a a.csv --form-b b.csv --out agreement.json`
2. Give the adjudicator the packets listed under `unresolved` (disagreements and "unsure"); rerun with
   `--adjudication c.csv`.
3. Only now unblind: the finding-to-line check compares each credited finding's line with the annotator's
   `weakness_line` (within two lines counts as on the line).
4. Report Cohen's kappa with its interval, the per-stratum and weighted label-error shares with intervals,
   and the finding-to-line count. The readiness gate requires kappa at or above the policy's `min_kappa`
   (default 0.6) and no unresolved packet.

An AI assistant may help a human annotator read code, but it cannot count as one of the two annotators.
