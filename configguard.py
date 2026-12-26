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


def assess(baseline, candidate, policy):
    before, after = parse_config(baseline), parse_config(candidate)
    if not isinstance(policy, dict) or not isinstance(policy.get("rules"), list):
        raise ValueError("policy requires a rules array")
    results, ids = [], set()
    contexts = {scope for scope, _ in after}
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
        matched = [c for c in contexts if fnmatchcase(c, scope)]
        present = sum(1 for context in matched if after[(context, command)])
        if mode == "require":
            passed = bool(matched) and present == len(matched)
        else:
            passed = present == 0
        results.append({"id": rule_id, "mode": mode, "scopes_checked": len(matched),
                        "scopes_with_command": present, "passed": passed})
    return {
        "drift": {"added": sum((after - before).values()), "removed": sum((before - after).values())},
        "findings": results,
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
