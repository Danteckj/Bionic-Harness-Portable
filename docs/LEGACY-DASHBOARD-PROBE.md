# Legacy dashboard portability patch (offline)
The patch is already integrated in this source release. No active files or services were modified.

- dashboard/stage4_resources.py delegates native probe/profile/Snapshot to the exact sibling current/stage4_resources.py. No private IP/SSH alias, no second host profile or network route. On Windows the exact sibling native security module is bound or refusal; no module search ambiguity. Legacy standalone import fallback remains usable for OFFLINE queue, never LIVE.
- Existing legacy ResourceManager API/permissions/ledger preserved; live budget device binding uses the trusted profile digest + exact GPU. Existing old live budgets require explicit calibration if migrating; no state migration or release of active lease.
- dashboard/stage4_comfy_smoke.py no hardcoded BASE. Before any HTTP/attempt directory, requires valid local profile with explicitly approved non-loopback private IPv4 Comfy queue endpoint (same remote worker, owner configured) and trusted worker identity. No profile, missing endpoint, controller/worker loopback ambiguity or mismatched GPU/host => no HTTP. Read-only probe remains read-only. Live requires existing explicit --live-no-model maintenance gate, idle queue and worker blockers, rechecks profile before fixed synthetic POST; no redirects/proxy/arbitrary graph/path and no default POST authorization. Existing attempt marker/no retry rules retained.

Evidence (Python 3.9.6, all offline/mocked):
- New portability 5 tests + existing fixed graph/PNG 3 + configured probe timeout 1 = 9/9 PASS.
- Legacy-only import without current sibling: FALLBACK_IMPORT_FAIL_CLOSED_PASS.
- Wider legacy suite (test_legacy_host_profile, test_stage4_comfy_smoke, test_stage4_resources, test_stage4_profile_ctl, test_stage4_dashboard): 32 total, 28 passed, 1 skipped, 3 errors also reproduced unchanged baseline: two child-process identity EXECUTOR_STATE_UNKNOWN (sandbox ps) and legacy Python 3.9 sqlite3.SQLITE_BUSY unavailable. Not claimed passing, no changes to those unrelated paths.
- No native Windows dashboard run or live Comfy smoke; actual existing permissions and operator gate required before live testing.
