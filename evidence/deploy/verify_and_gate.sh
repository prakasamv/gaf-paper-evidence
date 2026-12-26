#!/usr/bin/env bash
# Protected deployment job: verify every attestation with cosign, then let the GAF gate decide ONE artifact.
#
# TEMPLATE: written against cosign 2.x; not run in this supplement (it needs network access and real signing
# identities). Run it only in a job that untrusted code cannot modify (protected branch, protected environment,
# required reviewers), and keep GATE_STATE in storage that only this job can write.
#
# Producers (each in its own job, with its own OIDC identity) attest with, for example:
#   jq .predicate validation_report.statement.json > p.json
#   cosign attest-blob --yes --type https://in-toto.io/attestation/scai/v0.3 --predicate p.json \
#       --bundle report.bundle validation_report.json                          # evaluation identity
#   (the same for approval.json -> approval.bundle by the approver, status.jsonl -> status.bundle by the
#    evaluation identity, and the scan job's record for the artifact -> record.bundle)
set -euo pipefail

PLAN=${PLAN:?frozen plan.json}            APPROVAL=${APPROVAL:?approval.json}
REPORT=${REPORT:?validation_report.json}  STATUS=${STATUS:?status.jsonl}
ARTIFACT=${ARTIFACT:?artifact file (or set ARTIFACT_IMAGE for an OCI image)}
GATE_STATE=${GATE_STATE:?gate state file in protected storage}  LOG=${LOG:-deploy_decisions.jsonl}
SCAI=https://in-toto.io/attestation/scai/v0.3
GAF=${GAF:-python3 evidence/gaf_evidence.py}

field() { python3 -c "import json,sys; d=json.load(open('$PLAN')); print(eval(sys.argv[1], {}, {'p': d}))" "$1"; }
EVAL_ID=$(field "p['signer']['identity']");        EVAL_ISS=$(field "p['signer']['issuer']")
REC_ID=$(field "p['record_signer']['identity']");  REC_ISS=$(field "p['record_signer']['issuer']")
APPROVER_ID=${APPROVER_IDENTITY:?the approver\'s certificate identity}; APPROVER_ISS=${APPROVER_ISSUER:?its OIDC issuer}

verify_blob() {  # file bundle identity issuer envelope_out
  cosign verify-blob-attestation --type "$SCAI" --bundle "$2" \
      --certificate-identity "$3" --certificate-oidc-issuer "$4" "$1"
  jq '.dsseEnvelope' "$2" > "$5"
}

verify_blob "$REPORT"   report.bundle   "$EVAL_ID"     "$EVAL_ISS"     report.env
verify_blob "$APPROVAL" approval.bundle "$APPROVER_ID" "$APPROVER_ISS" approval.env
verify_blob "$STATUS"   status.bundle   "$EVAL_ID"     "$EVAL_ISS"     status.env

if [[ -n "${ARTIFACT_IMAGE:-}" ]]; then         # OCI image, pinned by digest: repo@sha256:...
  cosign verify-attestation --type "$SCAI" --certificate-identity "$REC_ID" --certificate-oidc-issuer "$REC_ISS" \
      "$ARTIFACT_IMAGE" | head -n1 > record.env
  DIGEST="sha256:${ARTIFACT_IMAGE##*@sha256:}"
else
  verify_blob "$ARTIFACT" record.bundle "$REC_ID" "$REC_ISS" record.env
  DIGEST="sha256:$(sha256sum "$ARTIFACT" | cut -d' ' -f1)"
fi

PROV_ARGS=()
if [[ -n "${PROVENANCE_BUNDLE:-}" ]]; then      # SLSA provenance, when a source scan must be linked to the build
  cosign verify-blob-attestation --type slsaprovenance1 --bundle "$PROVENANCE_BUNDLE" \
      --certificate-identity "${BUILDER_IDENTITY:?}" --certificate-oidc-issuer "${BUILDER_ISSUER:?}" "$ARTIFACT"
  jq '.dsseEnvelope' "$PROVENANCE_BUNDLE" > provenance.env
  PROV_ARGS=(--provenance-envelope provenance.env)
fi

# Exit 0 only for ELIGIBLE; HOLD (1) and BLOCK (2) stop the job. Missing OPA, a timeout or an undefined Rego
# result are holds.
$GAF gate --plan "$PLAN" --approval "$APPROVAL" --report "$REPORT" --status "$STATUS" \
    --report-envelope report.env --approval-envelope approval.env --status-envelope status.env \
    --record-envelope record.env --artifact-digest "$DIGEST" "${PROV_ARGS[@]}" \
    --gate-state "$GATE_STATE" --log "$LOG"

echo "deploying exactly $DIGEST"   # deploy by this digest only, never by tag
