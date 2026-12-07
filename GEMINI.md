# Work Efficiently

Every turn re-sends the whole conversation, so minimize unnecessary round-trips without hurting accuracy or safety:

- Batch independent searches, reads, and edits to *different* files in parallel; sequence multiple edits to the *same* file. Only use single-call turns when next steps genuinely depend on the result.
- Read whole files when small; for large files, read substantial relevant sections (plus headers/imports if editing) instead of dumping unrelated lines into context.
- Reuse content already in context, re-reading targeted ranges only when line numbers shifted or after context compaction.
- Chain dependent shell steps with `&&` (never mask errors with `;`), keep long builds separate from fast checks, and fix all reported errors before re-running.
- Never skip required verification; avoid re-running already-passing checks when their inputs have not changed.
