"""Offline, deterministic network configuration policy validation."""
from __future__ import annotations

import argparse
from collections import Counter
from fnmatch import fnmatchcase
import json
from pathlib import Path


def normalized(line):
    return " ".join(line.strip().split())


def parse_config(text):
    """Return command occurrences keyed by (top-level context, normalized command)."""
    commands = Counter()
    context = None
    for raw in text.splitlines():
        command = normalized(raw)
        if not command or command.startswith("!"):
            context = None
            continue
        if not raw[0].isspace():
            context = command
            commands[(context, command)] += 1
        elif context is not None:
            commands[(context, command)] += 1
        else:
            raise ValueError("indented command without a parent stanza")
    return commands


def evaluate_rule(commands, scope, command, mode):
    """Return matched and violating scopes, including missing required scope."""
    matched = {context for context, _ in commands if fnmatchcase(context, scope)}
    present = {context for context in matched if commands[(context, command)]}
    violations = matched - present if mode == "require" else present
    missing = mode == "require" and not matched
    return matched, present, violations, missing


def assess(baseline, candidate, policy):
    before, after = parse_config(baseline), parse_config(candidate)
    if not isinstance(policy, dict) or not isinstance(policy.get("rules"), list):
        raise ValueError("policy requires a rules array")
    results, ids = [], set()
    for rule in policy["rules"]:
        if not isinstance(rule, dict):
            raise ValueError("invalid rule")
        rule_id, scope, command, mode = (rule.get(k) for k in ("id", "scope", "command", "mode"))
        if not all(isinstance(x, str) and x.strip() for x in (rule_id, scope, command)):
            raise ValueError("rule ID, scope and command are required strings")
        if rule_id in ids or mode not in ("require", "forbid"):
            raise ValueError("duplicate rule ID or unsupported mode")
        ids.add(rule_id)
        command = normalized(command)
        old_matched, _, old_bad, old_missing = evaluate_rule(before, scope, command, mode)
        matched, present, bad, missing = evaluate_rule(after, scope, command, mode)
        baseline_passed = not old_bad and not old_missing
        passed = not bad and not missing
        if baseline_passed and not passed:
            transition = "introduced"
        elif not baseline_passed and passed:
            transition = "resolved"
        elif passed:
            transition = "unchanged_pass"
        else:
            transition = "persistent"
        results.append({
            "id": rule_id, "mode": mode, "scopes_checked": len(matched),
            "scopes_with_command": len(present), "passed": passed,
            "baseline_passed": baseline_passed, "transition": transition,
            "scope_delta": {
                "added": len(matched - old_matched),
                "removed": len(old_matched - matched),
                "new_violating": len(bad - old_bad),
                "cleared_violating": len(old_bad - bad),
                "baseline_missing_required_scope": old_missing,
                "candidate_missing_required_scope": missing,
            },
        })
    summary = {key: sum(f["transition"] == key for f in results)
               for key in ("introduced", "resolved", "persistent", "unchanged_pass")}
    return {
        "drift": {"added": sum((after - before).values()), "removed": sum((before - after).values())},
        "findings": results,
        "policy_summary": summary,
        "passed": all(finding["passed"] for finding in results),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("policy", type=Path)
    args = parser.parse_args()
    try:
        result = assess(args.baseline.read_text(encoding="utf-8"),
                        args.candidate.read_text(encoding="utf-8"),
                        json.loads(args.policy.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
