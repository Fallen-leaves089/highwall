# Policy Language

Policy schema: `highwall.agent-policy.v1`.

## Decisions

- `allow`: the caller may execute only when the process exit code is 0.
- `deny`: the action is refused.
- `require_approval`: the action is not allowed yet. A deterministic `approval_id` is
  returned for a separate authorization system.

`default_decision` must be the literal `deny`.

## Precedence

1. Validation and pinned policy hash.
2. Tenant equality.
3. Request risk must not exceed `policy.max_risk`.
4. Any matching deny rule.
5. Any matching require-approval rule.
6. Any matching allow rule.
7. Default deny.

Within the same decision class, the first matching rule in policy order supplies the
`matched_rule_id`. Deny always wins even when an allow rule appears earlier.

## Rule Matching

A rule matches only when every selector matches:

- `tools` against `request.tool_id`;
- `operations` against `request.operation`;
- `resources` against `request.resource`;
- `destinations` against `request.destination`;
- `data_classifications` against `request.data_classification`.

Each selector is a non-empty array. Matching is any-pattern-wins:

- exact string;
- `prefix*` matches a string prefix;
- `/path/**` matches `/path` and descendants under `/path/`;
- `*` matches any value;
- a rule's optional `max_risk` must also cover the request risk.

Keep patterns narrow. Do not use resource or classification `*` for an allow rule unless the
tool itself is tightly constrained.

## Local Executor Binding

`evaluate` does not need an executor hash. `execute` requires the matched allow rule to pin
`executable_sha256` to the SHA-256 of the absolute program path supplied after `--`. The
gateway validates this binding before writing the audit record and before spawning the
process.

This binds the program identity, not its argument semantics. Bind only narrow-purpose
executables. Never bind a general shell, PowerShell, Python, browser, or arbitrary script
interpreter unless arguments are separately constrained by a stronger broker.

## Limits and Validation

- policy file: at most 16 MiB;
- request file: at most 1 MiB;
- audit file: at most 128 MiB;
- at most 10,000 rules;
- at most 1,024 patterns per selector;
- rule IDs must be unique;
- IDs must be non-empty, compact ASCII up to 128 characters.

Any parse or validation error exits 1 and writes no audit record.
