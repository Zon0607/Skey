---
name: skey-pr-review
description: >-
  Run SKey Pro's independent PR/branch security and quality review workflow:
  check diff and SKEY_HIL_TEST leak guard, run skey_check.py --selftest, spawn
  a fresh zero-context read-only research subagent for red-team auditing in
  parallel with a ponytail-review connected-code/lean pass, and (when a PR
  exists) fetch GitHub CI status plus all PR review channels (pulls/comments,
  pulls/reviews, issues/comments) to separate real bugs from false positives.
---

# SKey Pro Independent PR Review Workflow

Use this skill when the user invokes `/skey-pr-review` or asks for an independent security and code-quality review of a branch or pull request in `Zon0607/Skey`.

## Procedure

1. **Identify scope & run fast local gates**
   - Determine the target base/head (default: `main..HEAD`, or the PR number/branch the user named).
   - Check `git status -s` and `git diff --stat <base>..<head>`.
   - Run the leak guard:
     ```powershell
     git grep -n 'SKEY_HIL_TEST' -- ':!.github/workflows/security.yml' ':!.gemini/styleguide.md' ':!docs/REVIEW_WORKFLOW.md' ':!.agents/skills/skey-pr-review/SKILL.md'
     ```
     Flag immediately as P0 if any match exists.
   - Run `python3 scripts/skey_check.py --selftest` (use the available Python interpreter; must exit 0 with no skipped checks).

2. **Launch a fresh zero-context read-only red-team subagent (background)**
   - Call `invoke_subagent` with `TypeName: "research"` and `Role: "Independent Security Reviewer"` **first** so it runs in parallel while Steps 3–4 execute.
   - Pass NO prior conversation context — only the target branch/commit range (remind it to read files via `git show <head>:<path>` if `<head>` is not the checked-out branch) and SKey's security checklist:
     - Crypto & memory wiping (`skey::secureZero`, `ScopedStringWipe`, constant-time comparisons, CSPRNG, no plaintext secret logs).
     - NVS/LittleFS crash recovery & fail-closed retry counters (atomic temp+rename, rollback symmetry, read-error handling).
     - FIDO2 CTAP2.1 compliance & BLE HID security (UP/UV/PII disclosure, canonical CBOR, `pinProto`/`perms` width, `HARDWARE_BOUND` non-exportability, LE SC + MITM + 16B key, dual-core prompt/stop races).
     - WebUSB / HTML XSS, request serialization, and `.github/workflows/security.yml` gaps.
   - Ask for severity-ranked findings (P0–P3) with exact `file:line`, exploit/failure scenario, and minimal fix.

3. **Run connected-code quality & lean review (`ponytail-review` lens)**
   - While the red-team subagent runs, inspect the diff **and** its connected callers, callees, tests, and docs (never the diff alone).
   - Review in priority order:
     1. **Bug:** wrong result, crash, missed edge case (empty, zero, wraparound, time zones), broken caller after signature/behavior change, fix applied in one caller instead of shared code.
     2. **Risk:** security holes, swallowed errors, out-of-order/non-atomic writes, data loss.
     3. **Scale (ESP32-S3):** RAM/Flash growth, heap leaks/unbounded lists, dual-core/task races, check-then-write races, polling loops.
     4. **Missing test:** risky new logic (branch, parser, crypto, persistence, bug fix) lacking a focused test that fails when broken.
     5. **Speed:** real slowdowns or wasted work inside hot loops.
     6. **Lean:** dead code, unused options, duplicated logic that must change together, re-implementing existing repo helpers or stdlib, speculative abstractions (YAGNI), functions mixing unrelated jobs.
   - Require a concrete input/call-path failure case for every finding. Respect intentional `shortcut:` comments unless the real load crosses their stated limit. Prefer minimal fixes that delete code.

4. **If reviewing a GitHub PR, collect CI & all PR review channels**
   - Run `gh pr checks <num> --repo Zon0607/Skey`.
   - Fetch **all three** comment/review endpoints with `--paginate` so top-level feedback (e.g., Muse AI) is never missed:
     - `gh api repos/Zon0607/Skey/pulls/<num>/comments --paginate` (inline diff comments: Codex, Gemini Code Assist)
     - `gh api repos/Zon0607/Skey/pulls/<num>/reviews --paginate` (review summaries & approval state)
     - `gh api repos/Zon0607/Skey/issues/<num>/comments --paginate` (general PR conversation comments: Muse AI, Codex summaries, etc.)
   - Cross-check every external finding against the actual code and CTAP2.1 / WebAuthn / NimBLE specs to label each item **True Positive** or **False Positive (with reason)**.

5. **Merge & report a single ranked action plan**
   - Wait for the red-team subagent, then deduplicate and merge security (Step 2) + quality/lean (Step 3) + verified external bot findings (Step 4) into one concise P0–P3 action plan, clearly separating confirmed fixes from rejected false positives.
   - Include `Lean: -<N> lines possible.` when removable bloat is found, and `Not checked:` (1 line) for any unverified gaps (e.g., elevated CTAPHID, hardware-only checks).
   - Do **not** edit files or push unless the user asks you to fix them.
