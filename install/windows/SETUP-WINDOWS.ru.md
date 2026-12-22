# Portable Windows bootstrap (candidate)

One existing MCP stdio endpoint. No model launch, app restart, extra service or live registration was performed by the author.

Place bootstrap_windows.py and test_bootstrap_windows.py under install/windows/ in the unified repo. Repository root must contain current/, shared/, skills/, workspace/ and an operator-trusted SHA256 JSON manifest mapping relative paths to digest. The manifest must include all runtime Python files, the three user-owned SKILL.md files, the two explicitly approved workflow-discipline references (context-budget.md and evidence-and-work-card.md), and workspace/AGENTS.md. Tests are retained in Git, not installed into the runtime directory.

The actual Python executable is explicit: run with the same python.exe that MCP will use. Use an existing supported Bionic installation under the current OS user's profile. Local project JSON is operator-provided using `current/config/runtime.windows.example.json`; substitute existing approved absolute project root and exact scope. The install root, config, state, rollback and ownership receipt must be private NTFS, never exFAT. A pre-existing private root is accepted; creating a new root requires the parent itself pass Win32 owner/DACL/inheritance proof. If that parent has an unsupported ACL, pre-provision an empty private root explicitly as in native R3 validation; do not broaden permissions. Project root can be local removable read scope only if native handle checks prove it.

PowerShell example (replace all local variables; no real records included):

    $repo = (Resolve-Path .).Path
    $py = (Get-Command python.exe).Source
    $root = Join-Path $env:LOCALAPPDATA 'BionicHarness'
    $projectConfig = '<operator-local-json>'
    & $py install/windows/bootstrap_windows.py --repo-root $repo --manifest "$repo/MANIFEST.sha256.json" --install-root $root --profile-home $env:USERPROFILE --python $py --project-config $projectConfig

Default is DRY_RUN_ONLY. Inspect changed hashes and blockers; no directories/configs are written. After **independently confirming all existing Bionic sessions are idle** and the owner authorizes changes, repeat with --apply --confirm-idle. Existing runtime/config bytes are preserved; differing config is BLOCKED (separate reviewed migration required). Native MCP schema must be observed servers[]; unknown schema -> BLOCKED. Existing unrelated entries are preserved semantically. Same owned entry -> no-op, conflicting unknown entry -> BLOCKED; updates require ownership receipt hash and preserve entry ID/enabled. Three named skills and exactly their two known references update only previously installed/byte-identical owned files. Other skill/reference paths are never installed. The exact manifest-pinned legacy manual source current/skills/harness-current/SKILL.md is copied into runtime only if present; never registered as an additional global skill. Workspace inserts one bounded marker-delimited owned block, preserves unrelated bytes, and never duplicates an already-contained unmarked template. --skip-workspace opts out explicitly. --mcp-name may set an initial name, but changing an existing owned name/duplicating known registration is blocked.

--host-profile optional local operator-owned profile; see host-profile patch. It is not required for the native MCP 16, but legacy live remote resource/recovery guards must have exact profile configured before any SSH probe. --checks-config optional pre-approved checks; default no dispatch rows.

Apply writes private rollback receipt and original bytes before any replacement. The backup remains entirely local. Rollback explicit, same repo/root/profile/python and manifest, with --rollback-receipt '<private receipt path>' --apply --confirm-idle (no project config needed). It refuses unknown target paths, changed current files, backup/hash mismatch, or tampered receipt; restores only exact owned changes. Automatic rollback attempts to restore prior bytes on install failure while leaving local state and unrelated settings intact. Do not copy backup/receipt/actual ng-mcp.json into Git.

One native apply result is CONFIGURED_NOT_LIVE, not LIVE. Confirm exact MCP tool list in a fresh Bionic native session at safe window. Do not stop or change current sessions, Full Access, Freefall or models for installation.

## Evidence
Mac fake-home planner/transaction tests:
    cd install/windows
    python3 -m unittest -v test_bootstrap_windows
10/10 passed in author environment (Python 3.9.6). Fake transaction covers backup, exact rollback, post-write failure restoration, idempotence, unrelated entry preservation, conflict, source tamper. Native bootstrap apply is NOT_RUN, so Windows dry-run + private isolated fixture installation/rollback still required on actual Windows before production. Existing R3 platform tests remain the separately proven MCP native baseline.
