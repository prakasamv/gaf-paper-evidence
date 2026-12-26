"""Production monitoring: exact operating characteristics, threshold design, and the signed status log.

The class-level CUSUM of Property 4 restarts at zero whenever its score would go negative, so its chance of
a false alarm grows with the number of observed weaknesses. Thresholds are therefore chosen from a stated
false-alarm limit over a stated horizon, split across mandatory classes and attempts (monitor-design), not
from ln(1/alpha_a) alone.

Revocations never touch the validation report: they are appended to a hash-chained status log whose every
change is one atomic write (crash-safe), whose events are applied once (replay-safe), and whose head carries
a freshness deadline. One alarm in any mandatory class holds the whole scope until a new attempt is approved."""
from __future__ import annotations

import json
import math
import os
from datetime import timedelta
from pathlib import Path

from .core import SCAI_TYPE, Refusal, dump, file_sha, iso, load, now_iso, read_csv, sha, statement, ts, write_atomic
from .plan import check_plan


# ------------------------------------------------------------------ exact operating characteristics
def increments(beta: float, rho: float, factor: float) -> tuple[float, float, float, float]:
    q1 = min(factor * beta, 0.95)
    p0, p1 = rho * beta / (1 - beta + rho * beta), rho * q1 / (1 - q1 + rho * q1)
    return math.log(p1 / p0), math.log((1 - p1) / (1 - p0)), p0, p1


def observed_miss_share(q: float, rho: float) -> float:
    """Share of observed weaknesses that are audited misses when every catch is observed and misses are
    audited at rate rho: a true miss rate q looks like rho*q/(1 - q + rho*q)."""
    return rho * q / (1 - q + rho * q)


def alarm_cdf_renewal(p: float, up: float, down: float, h: float, T: int):
    """P(first alarm <= t), t = 0..T, for the reset-at-zero CUSUM, exactly (up to float rounding).

    Between resets the score after tau steps with k misses is k*up + (tau-k)*down, so one excursion from zero
    is tracked by the distribution of k; it ends in an alarm (score >= h) or a reset (score <= 0), after which
    the process starts afresh: F(t) = A(t) + sum_tau r_tau F(t - tau)."""
    import numpy as np
    a, r = np.zeros(T + 1), np.zeros(T + 1)
    live = {0: 1.0}
    for tau in range(1, T + 1):
        new = {}
        for k, w in live.items():
            for kk, pr in ((k + 1, p), (k, 1 - p)):
                s = kk * up + (tau - kk) * down
                m = w * pr
                if s >= h:
                    a[tau] += m
                elif s <= 0:
                    r[tau] += m
                else:
                    new[kk] = new.get(kk, 0.0) + m
        live = {k: w for k, w in new.items() if w > 1e-300}
        if not live:
            break
    A = np.cumsum(a)
    F = np.zeros(T + 1)
    for t in range(1, T + 1):
        F[t] = A[t] + np.dot(r[1:t + 1], F[t - 1::-1][:t])
    return F


def alarm_cdf_forward(p: float, up: float, down: float, h: float, T: int):
    """The same quantity by a different method, for cross-checking: forward recursion over the full state
    (misses m, catches c since the last reset), with resets returning mass to the zero state."""
    import numpy as np
    M = int((h + T * -down) / up) + 3
    C = T + 2
    score = np.arange(M)[:, None] * up + np.arange(C)[None, :] * down
    dist = np.zeros((M, C))
    dist[0, 0] = 1.0
    F, alarm = np.zeros(T + 1), 0.0
    for t in range(1, T + 1):
        new = np.zeros_like(dist)
        miss_s = score[1:, :]                     # score after a miss, for states m = 0..M-2
        go_alarm = miss_s >= h
        alarm += (dist[:-1, :] * p)[go_alarm].sum()
        new[1:, :] += np.where(go_alarm, 0.0, dist[:-1, :] * p)
        catch_s = score[:, 1:]                    # score after a catch, for states c = 0..C-2
        reset = catch_s <= 0
        stay = dist[:, :-1] * (1 - p)
        new[0, 0] += stay[reset].sum()
        new[:, 1:] += np.where(reset, 0.0, stay)
        new[0, 1:] = 0.0                          # zero-misses states only ever reset
        dist = new
        F[t] = alarm
    return F


def operating(beta, rho, factor, h, q, T, cap=None):
    up, down, _, _ = increments(beta, rho, factor)
    F = alarm_cdf_renewal(observed_miss_share(q, rho), up, down, h, max(T, cap or T))
    out = {"by_1000": float(F[min(1000, len(F) - 1)]), "by_horizon": float(F[T])}
    if cap:
        out["mean_delay"] = float(sum(1 - F[t] for t in range(cap)))
        out["median_delay"] = int(next((t for t, f in enumerate(F) if f >= .5), -1))
        out["p90_delay"] = int(next((t for t, f in enumerate(F) if f >= .9), -1))
    return out


def threshold_for(beta, rho, factor, limit, T, lo=0.05, hi=40.0, iters=40):
    """Smallest CUSUM threshold whose false-alarm probability by T (true miss rate = beta) is <= limit."""
    up, down, _, _ = increments(beta, rho, factor)
    p = observed_miss_share(beta, rho)
    if alarm_cdf_renewal(p, up, down, hi, T)[T] > limit:
        raise Refusal(f"no threshold up to {hi} meets the limit {limit} over {T} observations")
    for _ in range(iters):
        mid = (lo + hi) / 2
        if alarm_cdf_renewal(p, up, down, mid, T)[T] <= limit:
            hi = mid
        else:
            lo = mid
    return hi


def cmd_monitor_design(a):
    pol = load(a.policy)
    H = pol["mandatory"]
    rho, factor = pol["audit_share"], pol.get("monitor_alt_factor", 4)
    per_class = a.scope_limit / (len(H) * a.attempts)
    rows = {}
    for c, beta in H.items():
        h = threshold_for(beta, rho, factor, per_class, a.horizon)
        oc_null = operating(beta, rho, factor, h, beta, a.horizon)
        oc_half = operating(beta, rho, factor, h, beta / 2, a.horizon)
        oc_drift = operating(beta, rho, factor, h, min(factor * beta, 0.95), a.horizon, cap=4 * a.horizon)
        rows[c] = {"threshold": h, "equivalent_alpha_audit": math.exp(-h), "false_alarm_by_horizon_at_beta": oc_null["by_horizon"],
                   "false_alarm_by_horizon_at_half_beta": oc_half["by_horizon"], "drift_mean": oc_drift["mean_delay"],
                   "drift_median": oc_drift["median_delay"], "drift_p90": oc_drift["p90_delay"]}
        print(f"{c}: threshold {h:.3f} (alpha_a equivalent {math.exp(-h):.2e}); false alarm by {a.horizon}: "
              f"{oc_null['by_horizon']:.4f} at beta, {oc_half['by_horizon']:.4f} at beta/2; drift to {factor}*beta caught after "
              f"{oc_drift['mean_delay']:.0f} on average (median {oc_drift['median_delay']}, 90th pct {oc_drift['p90_delay']})")
    block = {"scope_false_alarm_limit": a.scope_limit, "horizon_observed_weaknesses_per_class": a.horizon,
             "attempts_budgeted": a.attempts, "per_class_limit": per_class, "allocation": "Bonferroni over classes and attempts",
             "thresholds": {c: r["threshold"] for c, r in rows.items()}, "design": rows}
    if a.write:
        pol["monitor"] = block
        dump(pol, a.policy)
        print(f"monitor block written into {a.policy} (freeze it next)")
    elif a.out:
        dump(block, a.out)


# ------------------------------------------------------------------ status log
class StatusLog:
    """Hash-chained JSON-lines log. Entries: open, alarm, checkpoint. Sequence numbers are contiguous."""

    def __init__(self, path):
        self.path = Path(path)
        self.entries = []
        if self.path.exists():
            prev = "genesis"
            for i, line in enumerate(self.path.read_text().splitlines(), 1):
                e = json.loads(line)
                body = {k: v for k, v in e.items() if k != "hash"}
                if e.get("seq") != i:
                    raise Refusal(f"status log gap or reorder at line {i}")
                if e.get("prev") != prev or e.get("hash") != sha(body):
                    raise Refusal(f"status log edited or broken at seq {i}")
                self.entries.append(e)
                prev = e["hash"]

    @property
    def head(self):
        return self.entries[-1] if self.entries else None

    def add(self, kind: str, approval: dict, data: dict, time: str):
        e = {"seq": len(self.entries) + 1, "kind": kind, "time": time, "scope_id": approval["scope_id"],
             "plan_id": approval["plan_id"], "report_id": approval["report_id"], "approval_id": approval["approval_id"],
             "data": data, "prev": self.head["hash"] if self.head else "genesis"}
        e["hash"] = sha(e)
        self.entries.append(e)

    def commit(self):
        if os.environ.get("GAF_SIMULATE_CRASH_BEFORE_COMMIT"):
            raise RuntimeError("simulated crash before the status commit")
        write_atomic(self.path, "".join(json.dumps(x, sort_keys=True) + "\n" for x in self.entries))

    def checkpoint(self):
        cps = [e for e in self.entries if e["kind"] == "checkpoint"]
        return cps[-1]["data"] if cps else {"classes": {}, "applied": []}

    def alarms(self):
        return [e for e in self.entries if e["kind"] == "alarm"]

    def summary(self) -> dict:
        cp = self.checkpoint()
        return {"approval_id": self.head["approval_id"] if self.head else None, "seq": self.head["seq"] if self.head else 0,
                "head": self.head["hash"] if self.head else None, "held": bool(self.alarms()),
                "alarms": [{"cwe": e["data"]["cwe"], "time": e["time"], "seq": e["seq"]} for e in self.alarms()],
                "valid_until": cp.get("valid_until")}


def threshold_of(plan: dict, cwe: str) -> float:
    m = plan.get("monitor")
    if m and cwe in m.get("thresholds", {}):
        return float(m["thresholds"][cwe])
    return math.log(1 / plan["alpha_audit"])


def cmd_monitor(a):
    plan, approval = load(a.plan), load(a.approval)
    check_plan(plan)
    if approval["plan_id"] != plan["plan_id"]:
        raise Refusal("approval belongs to another plan")
    log = StatusLog(a.status)
    now = a.now or now_iso()
    if log.head is None:
        log.add("open", approval, {"thresholds": {c: threshold_of(plan, c) for c in plan["mandatory"]},
                                   "ttl_hours": plan.get("status_ttl_hours", 24)}, now)
    if any(e["approval_id"] != approval["approval_id"] for e in log.entries):
        raise Refusal("this status log belongs to another approval")
    cp = json.loads(json.dumps(log.checkpoint()))
    applied = set(cp.get("applied", []))
    classes = cp.setdefault("classes", {})
    rho = plan["audit_share"]
    events = read_csv(a.events) if a.events else []
    ignored = {"duplicate (already applied)": 0, "other scope or approval": 0, "not a mandatory class": 0,
               "before the approval": 0, "not caught or audited_miss": 0}
    new = []
    for e in events:
        if not e.get("event_id"):
            raise Refusal("every audit event needs an event_id (events are applied once)")
        if e["event_id"] in applied:
            ignored["duplicate (already applied)"] += 1
        elif e["scope_id"] != plan["scope_id"] or (e.get("approval_id") and e["approval_id"] != approval["approval_id"]):
            ignored["other scope or approval"] += 1
        elif e["cwe"] not in plan["mandatory"]:
            ignored["not a mandatory class"] += 1
        elif ts(e["time"]) < ts(approval["approved_at"]):
            ignored["before the approval"] += 1
        elif e["outcome"] not in ("caught", "audited_miss"):
            ignored["not caught or audited_miss"] += 1
        else:
            new.append(e)
            applied.add(e["event_id"])
    alarmed = {x["data"]["cwe"] for x in log.alarms()}
    for e in sorted(new, key=lambda x: (x["time"], x["event_id"])):
        c = e["cwe"]
        up, down, _, _ = increments(plan["mandatory"][c], rho, plan.get("monitor_alt_factor", 4))
        s = classes.setdefault(c, {"S": 0.0, "observed": 0, "audited_misses": 0})
        z = e["outcome"] == "audited_miss"
        s["S"] = max(0.0, s["S"] + (up if z else down))
        s["observed"] += 1
        s["audited_misses"] += z
        if s["S"] >= threshold_of(plan, c) and c not in alarmed:
            alarmed.add(c)
            log.add("alarm", approval, {"cwe": c, "event_id": e["event_id"], "S": s["S"], "observed": s["observed"]}, e["time"])
    cp.update(applied=sorted(applied), valid_until=iso(ts(now) + timedelta(hours=plan.get("status_ttl_hours", 24))))
    log.add("checkpoint", approval, cp, now)
    log.commit()
    st = statement(Path(a.status).name, file_sha(a.status), SCAI_TYPE, {
        "attributes": [{"attribute": "GAF_SCOPE_STATUS", "conditions": log.summary()}],
        "producer": {"name": plan["evaluation_identity"], "uri": plan["signer"]["identity"]}})
    dump(st, Path(a.status).with_suffix(".statement.json"))
    sm = log.summary()
    for c in plan["mandatory"]:
        s = classes.get(c, {"S": 0.0, "observed": 0, "audited_misses": 0})
        print(f"{c}: {s['observed']} observed weaknesses, {s['audited_misses']} audited misses, CUSUM {s['S']:.2f} / "
              f"{threshold_of(plan, c):.2f}{'  ALARM' if c in alarmed else ''}")
    print(f"status seq {sm['seq']}: {'HELD (a mandatory class alarmed; re-qualify with a new attempt)' if sm['held'] else 'not held'}; "
          f"fresh until {sm['valid_until']}; {len(new)} events applied, ignored {dict((k, v) for k, v in ignored.items() if v)}")
