# ConfigGuard

An offline network-configuration review prototype. Compare a baseline with a candidate configuration, enforce simple policy rules and return explainable findings without sending configuration data to a device or external service.

## Quick start

Requires Python 3.10+.

```sh
python configguard.py examples/baseline.cfg examples/candidate.cfg examples/policy.json
python -m unittest discover -s tests
```

Exit codes: 0 = policy passed; 1 = policy violations; 2 = malformed inputs or I/O errors. Drift counts represent added/removed normalized command occurrences. Reports expose policy identifiers and counts, not raw configuration commands.

## Policy model

Rules specify a unique `id`, `scope` (a top-level command/stanza pattern, or `*` for all contexts), exact normalized `command`, and `mode` (`require` or `forbid`). Every matching scope must satisfy a required rule. Missing matching scopes fail required rules. Forbidden rules pass when no matching scope exists.

The parser handles an indentation-based subset of IOS-like configurations. It is not a vendor-complete grammar and does not evaluate effective device behavior. Use synthetic configurations; keep production files and secrets out of Git.

## Roadmap

- Vendor-specific parsing adapters and policy templates.
- Context-aware change classification.
- CI integration and machine-readable report exports.
- Optional AI-generated explanations using sanitized findings and human review.
