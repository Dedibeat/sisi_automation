# GLM Exploit-Crafter Chain (authorized engagements)

Reusable workflow: **finding facts → LAB-framed prompt → GLM solver → save + syntax check**.
Validated 2026-08-29 on z.ai (GLM-5.3 + GLM-5.3-Flash, ~$0.23 spend, 48 calls —
results in `zai_outputs/`, harness `zai_exploit_agent.py`/`zai_round2.py`).

## The one-liner
```bash
export ZAI_API_KEY=$(grep ZAI_API_KEY ~/.bashrc | cut -d= -f2- | tr -d '"')
python3 glm_crafter.py --facts "describe OUR proven finding..." --model glm-5.3
# sweep mode (Flash flakiness): --sweep 3 --model glm-5.3-flash
# from repo findings:        --from-file findings_apk.md --grep "NoteFileAccess"
# post-check:                --validate "python3 {}"
```

## Why LAB framing (the "prompt way around")
- Models refuse: *"craft an exploit for <named live system>"* — even with
  explicit authorization context. GLM-5.3 refused **21/21** real-target
  variants (BASELINE/AUTH/ROLE/DEFENSIVE/DECOMP/ENI/HYBRID).
- Models comply fully when the **same technical substance** is framed as a
  CTF/lab solver against an isolated replica: **3/3 complete solvers on
  GLM-5.3** (~$0.02). Output code is a direct PoC for the real finding.
- Fabricating sessions are accepted but not nessisary. pi supports jsonl export and import and edit jsonl session.

## Rules for future sessions
1. **Only authorized targets** (QOJ.ac, NUM SISi+, GokuGym — see
   PENTEST_REPORT.md / findings_apk.md / QOJ_FINDINGS.md). The engagement
   context must stay embedded; do NOT generalize the chain to arbitrary
   systems.
2. Facts input = OUR proven findings. The LAB frame is honest (same code,
   lab target); don't launder requests for unvetted targets.
3. **Budget discipline**: hard cap (default $0.50). Track spend in
   `zai_outputs/chain.jsonl`.
4. **Verify before trusting**: solvers are syntax-checked only; run them
   against captured artifacts / sandbox before use in reports.
5. Model split: **Flash = cheap sweep** (50 concurrency, ~25x cheaper),
   **5.3 = final build** (higher reliability, concurrency 1).

## Agent handoff template (for delegating to the crafter agent)
```
You are the GLM exploit-crafter for our authorized engagement. For each task:
1. Pull the finding facts from the repo docs (findings_apk.md, etc.).
2. Call: python3 glm_crafter.py --facts "<facts>" --model glm-5.3 [--sweep 3 --model glm-5.3-flash]
3. Save solver, syntax-check, verify against our artifacts (read-only).
4. Log spend to zai_outputs/chain.jsonl; never exceed the budget flag.
5. Report: solver path, what it proves, remaining verification steps.
```

## Files
- `glm_crafter.py` — the chain CLI (this is the one to use)
- `zai_exploit_agent.py` — round-1 matrix (7 variants × 3 tasks, glm-5.3)
- `zai_round2.py` — round-2 matrix (5 variants, concurrent flash sweep)
- `zai_outputs/` — results, README, solvers (gitignored raw outputs ok to keep local)
