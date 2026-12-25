# <Milestone / Branch> Review

**Verdict**: `<Ship | Keep, Hold for P0s | Rework>`
**Scope**: `<base>..<head>` (`N` commits, `F` files, `+A / -D` lines).
**Verification**: Read-only; installed JAR SHA-256 matches build: `<yes / no / static-only>`.

## Key Findings

### P0 — Semantic Correctness or Data Corruption
- **P0-1. <Title>** (`path/File.java:line`)
  - *Status*: `<reproduced on real binary | confirmed in code path | needs experiment>`
  - *Reachable condition*: ...
  - *Observed error*: before/after C or P-code snippet + address
  - *Minimal fix & blocking regression*: ...

### P1 — Lifecycle, Upgrade, and Maintainability
- **P1-1. <Title>** (`path/File.java:line`)
  - Concrete maintenance impact (e.g. next change requires updating N places /
    revocation mismatch between two paths).

## Verification Coverage

| Check | Run Now? | Result (Pass / Total) | Gaps / Caveats |
| --- | --- | --- | --- |
| `./gradlew check` | | | |
| Semantic fixtures (`arguments`/`dispatch`/`returns`/`corpus`) | | | |
| Real-app binaries (ARM64 + x64) | | | |
| Existing-DB upgrade | | | |

## Example: Auditing a Test Change

If a commit widens a test to accept both `allocate_double_stub` and
`Stub_AllocateDouble` in `VerifyDartReturns.java`, verify that the surrounding
High P-code assertions still prove `readBox`'s return value flows through the
allocation to the 8-byte store—not merely that *some* `double` store exists.
Check whether the `overwrite` counterexample still fails if that flow breaks.
