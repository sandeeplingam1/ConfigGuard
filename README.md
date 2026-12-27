# ConfigGuard

An offline network-configuration review prototype. Compare a baseline with a candidate configuration, enforce simple policy rules and return explainable findings without sending configuration data to a device or external service.

## Quick start

Compatible with Python 3.10+; use a supported Python 3.11+ release. CI tests Python 3.11 and 3.12.

```sh
python configguard.py examples/baseline.cfg examples/candidate.cfg examples/policy.json
python -m unittest discover -s tests
```

Exit codes: 0 = policy passed; 1 = policy violations; 2 = malformed inputs or I/O errors. Drift counts represent added/removed normalized command occurrences. Reports expose policy identifiers and counts, not raw configuration commands.

## Policy model

Rules specify a unique `id`, `scope` (a top-level command/stanza pattern, or `*` for all contexts), exact normalized `command`, and `mode` (`require` or `forbid`). Every matching scope must satisfy a required rule. Missing matching scopes fail required rules. Forbidden rules pass when no matching scope exists.

The parser handles an indentation-based subset of IOS-like configurations. It is not a vendor-complete grammar and does not evaluate effective device behavior. Use synthetic configurations; keep production files and secrets out of Git.

## Change impact review

The JSON report compares policy outcomes against the baseline as well as the
candidate, without revealing matched stanza names or command text:

| Transition | Meaning |
| --- | --- |
| `introduced` | Baseline passes, candidate fails |
| `resolved` | Baseline fails, candidate passes |
| `persistent` | Both fail |
| `unchanged_pass` | Both pass |

Each finding also includes a `scope_delta` with the number of matching
scopes added or removed, new and cleared violating scopes, and whether a
required scope is absent. A cleared violation may result from removing a
stanza, not fixing its configuration; inspect the removed-scope count.
The summary counts rule transitions, not unique devices or interfaces.
Policy IDs are supplied by the caller: use non-sensitive identifiers.

In the included lab example, enabling one disabled port introduces two
policy violations. The command returns exit code 1 and reports one added
and one removed configuration command.

Existing candidate-based gating remains unchanged: any failed candidate
rule returns exit code 1, even if the same rule failed in the baseline.

## Roadmap

- Vendor-specific parsing adapters and policy templates.
- Context-aware change classification.
- CI integration and machine-readable report exports.
- Optional AI-generated explanations using sanitized findings and human review.
