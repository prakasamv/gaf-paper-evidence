"""Detectors: SARIF intake and rule-change (inheritance) checks.

Inheritance (Property 3) is shown structurally for an OR gate: the gate implementation is unchanged, every
old detector keeps its version, rule pack and filters, no rule is newly excluded, and the crosswalk keeps
every mapping. Old findings cannot show what an added detector would catch."""
from __future__ import annotations

import re
from pathlib import Path

from .core import cwe_num, dump, load, parse_findings, read_csv


def cmd_sarif(a):
    doc = load(a.sarif)
    out = []
    for run in doc.get("runs", []):
        tool = run["tool"]["driver"]["name"].lower()
        rules = {}
        for rl in run["tool"]["driver"].get("rules", []):
            props = rl.get("properties", {})
            tags = " ".join(props.get("tags", []) + [str(props.get("cwe", ""))])
            cw = {int(m) for m in re.findall(r"cwe[-/:_ ]?0*(\d+)", tags, re.I)}
            for rel in rl.get("relationships", []):
                if rel.get("target", {}).get("toolComponent", {}).get("name", "").upper() == "CWE":
                    cw.add(int(re.sub(r"\D", "", rel["target"]["id"])))
            rules[rl["id"]] = (sorted(cw), props.get("security-severity"))
        for res in run.get("results", []):
            level = res.get("level", "warning")
            cw, sev = rules.get(res.get("ruleId"), ([], None))
            if level not in a.levels.split(","):
                continue
            if a.min_security_severity and (sev is None or float(sev) < a.min_security_severity):
                continue
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            out.append({"tool": tool, "rule_id": res.get("ruleId"), "cwes": cw, "level": level,
                        "file": loc.get("artifactLocation", {}).get("uri"), "line": loc.get("region", {}).get("startLine")})
    if a.out:
        dump(out, a.out)
    by_file = {}
    for f in out:
        by_file.setdefault(f["file"], []).append(f"{f['tool']}:{f['rule_id']}:{','.join(map(str, f['cwes']))}")
    for k, v in by_file.items():
        print(f"{k}\t{';'.join(v)}")


def credited(f: dict, task: int, rule: dict, parents: dict) -> bool:
    if f["tool"] not in rule["detectors"] or f["rule_id"] in rule.get("excluded_rules", []):
        return False
    if task in f["cwes"]:
        return True
    if rule.get("crosswalk", {}).get("mode") == "mapped":
        return any(task in parents.get(str(c), []) or c in parents.get(str(task), []) for c in f["cwes"])
    return False


def structural_differences(old: dict, new: dict, po: dict, pn: dict) -> list[str]:
    reasons = []
    old_impl, new_impl = old.get("gate_implementation_digest"), new.get("gate_implementation_digest")
    if (not isinstance(old_impl, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", old_impl)
            or not isinstance(new_impl, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", new_impl)):
        reasons.append("gate implementation identity missing or invalid")
    elif old_impl != new_impl:
        reasons.append("gate implementation changed")
    for d, cfg in old["detectors"].items():
        ncfg = new["detectors"].get(d)
        if ncfg is None:
            reasons.append(f"detector {d} removed")
            continue
        for field in ("version", "rules", "filters"):
            if cfg.get(field) != ncfg.get(field):
                reasons.append(f"detector {d}: {field} changed ({cfg.get(field)!r} -> {ncfg.get(field)!r})")
    added = sorted(set(new.get("excluded_rules", [])) - set(old.get("excluded_rules", [])))
    if added:
        reasons.append(f"newly excluded rules {added}")
    mo, mn = old.get("crosswalk", {}).get("mode", "exact"), new.get("crosswalk", {}).get("mode", "exact")
    if mo == "mapped" and (mn != "mapped" or any(set(v) - set(pn.get(k, [])) for k, v in po.items())):
        reasons.append("the new crosswalk drops mappings")
    return reasons


def cmd_inherit(a):
    old, new = load(a.old), load(a.new)
    bo, bn = Path(a.old).resolve().parent, Path(a.new).resolve().parent
    po = load(bo / old["crosswalk"]["parents_table"]) if old.get("crosswalk", {}).get("mode") == "mapped" else {}
    pn = load(bn / new["crosswalk"]["parents_table"]) if new.get("crosswalk", {}).get("mode") == "mapped" else {}
    reasons = structural_differences(old, new, po, pn)
    added = sorted(set(new["detectors"]) - set(old["detectors"]))
    res = {"inherits_by_construction": not reasons, "reasons": reasons, "added_detectors": added,
           "note": "added detectors cannot lower class credit under the OR rule; old findings say nothing about their recall"}
    if not reasons:
        print("inherits by construction (Property 3): every positive the old rule credits, the new rule credits. "
              f"The new record cites the parent report and keeps its expiry. Added: {added or 'none'}.")
    else:
        print("does not inherit by construction: " + "; ".join(reasons))
    if a.ledger:
        drops, counts = [], {}
        for r in read_csv(a.ledger):
            fs, t = parse_findings(r.get("findings")), cwe_num(r["cwe"])
            m_old, m_new = any(credited(f, t, old, po) for f in fs), any(credited(f, t, new, pn) for f in fs)
            c = counts.setdefault(r["cwe"], [0, 0, 0])
            c[0] += 1
            c[1] += m_old
            c[2] += m_new
            if m_new < m_old:
                drops.append(r["change_id"])
        res.update(positives_losing_credit=drops, rescored_counts={c: [n, bn_] for c, (n, bo_, bn_) in counts.items()},
                   old_counts={c: [n, bo_] for c, (n, bo_, bn_) in counts.items()},
                   rescore_valid=not any("version" in x or "rules changed" in x or "filters" in x
                                         or "gate implementation" in x for x in reasons),
                   rescore_note="re-scoring stored findings is valid only when the gate implementation and every kept "
                                "detector's version, rules and filters are unchanged; otherwise re-scan the stored positives")
        print(f"stored findings: {len(drops)} positives lose class credit; re-scored counts {res['rescored_counts']} "
              f"(old {res['old_counts']}); re-scoring {'valid' if res['rescore_valid'] else 'NOT valid: re-scan the positives'}")
    if a.out:
        dump(res, a.out)
