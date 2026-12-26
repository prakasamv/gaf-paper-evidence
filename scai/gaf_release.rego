# GAF decision contract as an OPA/Rego policy (Section 3 of the paper).
#
# Input: {"record": ..., "artifact_digest": ..., "policy": ..., "reports": {...}, "now": RFC 3339}
# in the shape that gaf_verify.py uses (see test_policy.py). A deploy gate fills it from the SCAI
# attestation (gaf_record.scai.json) after in-toto/Sigstore has checked the signatures;
# record.signature_valid and report.signature_valid carry those results.
# Precedence: invalid > block > hold > eligible.
#
# Statistics without logarithms: a one-sided Clopper-Pearson limit on the miss rate is at most
# beta exactly when P(X <= misses | n, beta) <= delta, so the policy evaluates that binomial tail
# term by term. The anytime-valid mixture e-process is evaluated directly.
#
# Written so that OPA and rego-cpp evaluate it alike: classic iteration (x := xs[_]), one
# definition per function, and no string defaults in object.get.
package gaf.release

import rego.v1

decision := "invalid" if {
	count(invalid) > 0
} else := "block" if {
	count(block) > 0
} else := "hold" if {
	count(hold) > 0
} else := "eligible"

reasons := invalid if decision == "invalid"

reasons := block if decision == "block"

reasons := hold if decision == "hold"

reasons := {"all mandatory classes within budget; later release controls still apply"} if decision == "eligible"

rec := input.record

pol := input.policy

# ---------------------------------------------------------------- 1. authenticate and bind
invalid contains "record signature does not verify" if not rec.signature_valid

invalid contains "record subject is not this artifact's digest" if rec.subject != input.artifact_digest

invalid contains "record was decided under another policy" if rec.policy_digest != pol.digest

invalid contains msg if {
	rec.validation_report != pol.pinned_report
	msg := sprintf("record cites report %s, the policy in force pins %s", [rec.validation_report, pol.pinned_report])
}

# ---------------------------------------------------------------- 2. block: no evidence needed
block contains msg if {
	f := rec.scan.findings[_]
	f.blocks_rule == true
	msg := sprintf("finding %s triggers the rule", [f.rule])
}

block contains msg if {
	f := rec.scan.findings[_]
	{"CRITICAL", "HIGH"}[f.severity]
	pol.mandatory[f.cwe]
	msg := sprintf("severity override: %s (%s)", [f.rule, f.cwe])
}

# ---------------------------------------------------------------- 3. hold
rep := input.reports[rec.validation_report]

hold contains msg if {
	det := pol.required_detectors[_]
	not rec.scan.detectors[det]
	msg := sprintf("required detector %s is missing", [det])
}

hold contains msg if {
	det := pol.required_detectors[_]
	st := rec.scan.detectors[det]
	st != "ok"
	msg := sprintf("required detector %s is %s", [det, st])
}

hold contains msg if {
	not input.reports[rec.validation_report]
	msg := sprintf("report %s not available", [rec.validation_report])
}

inherited if pol.inherits[rec.rule_digest] == rep.rule_digest

hold contains "report covers another rule digest" if {
	rep.rule_digest
	rec.rule_digest != pol.rule_digest
}

hold contains "report covers another rule digest" if {
	rep.rule_digest != rec.rule_digest
	not inherited
}

hold contains "scope revoked by the audit monitor" if rep.revoked == true

hold contains "report not signed by an independent evaluation identity" if {
	rep.rule_digest
	not rep.signature_valid
}

hold contains "report not signed by an independent evaluation identity" if {
	pol.generator_and_tuner_identities[_] == rep.signer
}

hold contains msg if {
	rep.rule_digest
	not in_window
	msg := sprintf("report outside its validity window (%s to %s)", [rep.issued, rep.expires])
}

in_window if {
	now := ns(input.now)
	ns(rep.issued) <= now
	now < ns(rep.expires)
}

# RFC 3339 to nanoseconds; the zone designator Z is written as +00:00, which every Rego engine parses
ns(s) := time.parse_rfc3339_ns(replace(s, "Z", "+00:00"))

hold contains msg if {
	rep.rule_digest
	rec.scope[key]
	not rep.scope[key]
	msg := sprintf("scope key %s differs from the report", [key])
}

hold contains msg if {
	val := rec.scope[key]
	rep.scope[key] != val
	msg := sprintf("scope key %s differs from the report", [key])
}

hold contains "provenance shows untrusted context" if rec.provenance.untrusted_context == true

# ---------------------------------------------------------------- per-class evidence
n_classes := count(pol.mandatory)

delta := pol.alpha / n_classes

hold contains msg if {
	rep.rule_digest
	pol.mandatory[cwe]
	not rep.counts[cwe]
	msg := sprintf("%s: unmeasured", [cwe])
}

# anytime-valid certificate (Property 1): the class's e-process must reach |H| / alpha
hold contains msg if {
	rep.method == "anytime"
	budget := pol.mandatory[cwe]
	n := rep.counts[cwe][0]
	b := rep.counts[cwe][1]
	e_process(b, n - b, budget) < n_classes / pol.alpha
	msg := sprintf("%s: e-process below |H|/alpha", [cwe])
}

# fixed-sample certificate, k = 0: Clopper-Pearson limit at delta = alpha / |H|
hold contains msg if {
	rep.rule_digest
	not rep.method == "anytime"
	pol.k == 0
	budget := pol.mandatory[cwe]
	n := rep.counts[cwe][0]
	b := rep.counts[cwe][1]
	not within(n, b, budget, delta)
	msg := sprintf("%s: bound above its budget", [cwe])
}

# fallback for silent compromise, k > 0 (Property 2): k + 1 detectors must each certify alone
hold contains msg if {
	rep.rule_digest
	not rep.method == "anytime"
	pol.k > 0
	budget := pol.mandatory[cwe]
	rep.counts[cwe]
	count(usable_detectors(cwe, budget)) < pol.k + 1
	msg := sprintf("%s: fallback bound above its budget", [cwe])
}

usable_detectors(cwe, budget) := {name | spec := rep.detectors[name]; spec.weight > rep.threshold; n := spec.counts[cwe][0]; c := spec.counts[cwe][1]; n > 0; within(n, c, budget, delta / count(rep.detectors))}

# Clopper-Pearson upper limit on the miss rate <= budget  <=>  P(X <= misses | n, budget) <= delta
within(n, b, budget, dlt) if {
	b > 0
	binom_cdf(n - b, n, budget) <= dlt
}

# sum_{j=0}^{m} C(n, j) p^j (1-p)^(n-j), each term built as a product (no logarithms needed)
binom_cdf(m, n, p) := sum([t | j := numbers.range(0, m)[_]; t := term(j, n, p)])

# term j = (1-p)^n * prod_{i=1}^{j} (n-i+1)/i * p/(1-p); an empty product is 1, so j = 0 needs no branch
term(j, n, p) := power(1 - p, n) * product([r | i := numbers.range(0, j)[_]; i > 0; r := (((n - i) + 1) / i) * (p / (1 - p))])

power(x, k) := product([x | i := numbers.range(0, k)[_]; i > 0])

# mixture e-process: 1/2 on q' = 0 (only while no miss), 1/6 each on beta/4, beta/2, 3 beta/4
e_process(hits, misses, beta) := zero_part(hits, misses, beta) + sum([a | f := [0.25, 0.5, 0.75][_]; a := alt(f, hits, misses, beta)])

zero_part(hits, misses, beta) := (0.5 * power(1 / (1 - beta), hits)) * count([1 | misses == 0])

alt(f, hits, misses, beta) := ((1 / 6) * power(f, misses)) * power((1 - (f * beta)) / (1 - beta), hits)
