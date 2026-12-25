# ghidart Handoff — <Milestone / Date>

Write this like a short technical note to a colleague who has no chat history.

## 1. Goal & Decisions
- **User problem**: concrete function, action, or bug being solved.
- **Confirmed direction**: decisions already agreed with the user.
- **Open / deferred**: unresolved choices or deferred items and why shortcuts
  were rejected.

## 2. Exact Code & Environment State
- **Branch & commits**: `<branch>` at `<HEAD_SHA>` (relative to `<base>`).
- **Working tree**: staged, unstaged, and untracked files (and why).
- **Installed extension**: matches current build? Running GUI restarted?
- **Authorization boundary**: do not push, merge, tag, or close issues unless
  explicitly authorized.

## 3. Proven vs Unproven (Explicit Denominators)

| Check | Command / Input | Result (Matched / Passed / Total) | Notes |
| --- | --- | --- | --- |
| `./gradlew check` | | | |
| Fixture / real-app checks | | | |
| Upgrade / GUI checks | | | |

## 4. Next Decision Point
State the exact falsifiable divergence to investigate next—e.g.:
*"In the same `dispatch` image, `localNested` passes while `chained` loses the
receiver. Check whether the second `CALLIND` input traces to the first call's
output in High P-code; if connected, inspect fact storage/display, otherwise
check return contracts and intermediate clobbers."*
