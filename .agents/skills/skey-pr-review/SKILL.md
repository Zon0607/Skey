---
name: skey-pr-review
description: >-
  Run SKey Pro's independent PR/branch security review workflow: check diff and
  SKEY_HIL_TEST leak guard, run skey_check.py --selftest, spawn a fresh
  zero-context read-only research subagent for red-team auditing, and (when a PR
  exists) fetch GitHub CI status plus Codex/Gemini review comments to separate
  real bugs from false positives.
---

# SKey Pro Independent PR Review Workflow

Use this skill when the user invokes `/skey-pr-review` or asks for an independent security review of a branch or pull request in `Zon0607/Skey`.

## Procedure

1. **Identify scope & run local safety checks**
   - Determine the target base/head (default: `main..HEAD`, or the PR number/branch the user named).
   - Check `git status -s` and `git diff --stat <base>..<head>`.
   - Run the leak guard:
     ```powershell
     git grep -n 'SKEY_HIL_TEST' -- ':!.github/workflows/security.yml' ':!.gemini/styleguide.md' ':!docs/REVIEW_WORKFLOW.md' ':!.agents/skills/skey-pr-review/SKILL.md'
     ```
     Flag immediately as P0 if any match exists.
   - Run `python3 scripts/skey_check.py --selftest` (use the available Python interpreter).

2. **Launch a fresh zero-context read-only red-team subagent**
   - Call `invoke_subagent` with `TypeName: "research"` and `Role: "Independent Security Reviewer"`.
   - Pass NO prior conversation context — only the target branch/commit range (remind it to read files via `git show <head>:<path>` if `<head>` is not the checked-out branch) and SKey's security checklist:
     - Crypto & memory wiping (`skey::secureZero`, `ScopedStringWipe`, constant-time comparisons, CSPRNG, no plaintext secret logs).
     - NVS/LittleFS crash recovery & fail-closed retry counters (atomic temp+rename, rollback symmetry, read-error handling).
     - FIDO2 CTAP2.1 compliance & BLE HID security (UP/UV/PII disclosure, canonical CBOR, `pinProto`/`perms` width, `HARDWARE_BOUND` non-exportability, LE SC + MITM + 16B key, dual-core prompt/stop races).
     - WebUSB / HTML XSS, request serialization, and `.github/workflows/security.yml` gaps.
   - Ask for severity-ranked findings (P0–P3) with exact `file:line`, exploit/failure scenario, and minimal fix.

3. **If reviewing a GitHub PR, collect CI & external bot findings**
   - Run `gh pr checks <num> --repo Zon0607/Skey` and fetch inline review comments via `gh api repos/Zon0607/Skey/pulls/<num>/comments`.
   - Cross-check every `@codex` / `/gemini review` finding against the actual code and CTAP2.1 / WebAuthn / NimBLE specs to label each item **True Positive** or **False Positive (with reason)**.

4. **Report a single ranked action plan**
   - Merge subagent + external bot findings into one concise severity-ranked list (deduplicated), clearly separating confirmed fixes from rejected false positives.
   - Do **not** edit files or push unless the user asks you to fix them.
