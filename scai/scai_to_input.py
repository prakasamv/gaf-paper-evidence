#!/usr/bin/env python3
"""Map a GAF SCAI record and its pinned SCAI validation report into the input of gaf_release.rego.

Signature checks happen before this step (in-toto/Sigstore); pass their results as flags.

    python scai/scai_to_input.py scai/gaf_record.scai.json scai/validation_report_a1.scai.json \
        --policy scai/policy_A.json --now 2026-12-23T00:00:00Z > input.json
    opa eval -d scai/gaf_release.rego -i input.json data.gaf.release.decision
"""
import argparse
import json


def attrs(statement, name):
    return [a for a in statement["predicate"]["attributes"] if a["attribute"] == name]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("record")
    ap.add_argument("report")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--now", required=True)
    ap.add_argument("--artifact-digest", default="sha256:art")
    ap.add_argument("--record-signature-invalid", action="store_true")
    ap.add_argument("--report-signature-invalid", action="store_true")
    a = ap.parse_args()
    rec_st, rep_st = json.load(open(a.record)), json.load(open(a.report))
    d = attrs(rec_st, "GAF_DECISION")[0]["conditions"]
    record = {
        "signature_valid": not a.record_signature_invalid,
        "subject": "sha256:" + rec_st["subject"][0]["digest"]["sha256"],
        "policy_digest": d["policy_digest"], "rule_digest": d["rule_digest"],
        "validation_report": d["validation_report"], "scope": d["scope"],
        "scan": {"status": "complete", "detectors": attrs(rec_st, "GAF_SCAN_COMPLETE")[0]["conditions"]["detectors"],
                 "findings": attrs(rec_st, "GAF_FINDINGS")[0]["conditions"]["findings"]},
        "provenance": attrs(rec_st, "GAF_PROVENANCE")[0]["conditions"],
    }
    sc = attrs(rep_st, "GAF_VALIDATION_SCOPE")[0]["conditions"]
    report = {"rule_digest": "sha256:" + rep_st["subject"][0]["digest"]["sha256"], "scope": sc["scope"],
              "issued": sc["issued"], "expires": sc["expires"], "revoked": sc.get("revoked", False),
              "signer": rep_st["predicate"]["producer"]["name"], "signature_valid": not a.report_signature_invalid,
              "counts": {c["conditions"]["cwe"]: [c["conditions"]["tasks"], c["conditions"]["matched_blocks"]]
                         for c in attrs(rep_st, "GAF_CLASS_EVIDENCE")}}
    if sc.get("method") == "anytime":
        report["method"] = "anytime"
    json.dump({"record": record, "artifact_digest": a.artifact_digest, "policy": json.load(open(a.policy)),
               "reports": {d["validation_report"]: report}, "now": a.now}, __import__("sys").stdout, indent=1)


if __name__ == "__main__":
    main()
