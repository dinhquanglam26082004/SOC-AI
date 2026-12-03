# SOC-AI V2 · Phase 7 — Workflow Integration & Resource Control

Base: V2 commit `e5861d81f8d5d673b8c022b7f4b724d9943eafb1` and the delivered Phase 5/6 packages. Phase 7 is an integration implementation, not evidence of a successful production run. The GitHub Development branch was still at the Phase 4 commit when the package was prepared. Apply Phase 5 and 6 first (or use the cumulative Phase 5–7 archive). Keep local configuration and databases unchanged.

## Enable and switch engines

The existing API entry point `InvestigationGraph.run_alert()` selects the engine. V1 remains the default to avoid changing the running system without an explicit configuration change. Set these variables in the environment used by the actual API worker (e.g. its `.env` if that is the deployment's configuration source), then restart the relevant process/container:

```dotenv
# Adaptive V2 is the only executable investigation workflow; no engine switch is needed.
SOC_AI_V2_TIMEOUT=300
SOC_AI_V2_MODEL_CALLS=10
SOC_AI_V2_TOOL_CALLS=12
SOC_AI_V2_FINAL_RESERVE_SECONDS=45
SOC_AI_V2_BATCHES_PER_TASK=3
SOC_AI_V2_MAX_REPLANS=2
OLLAMA_KEEP_ALIVE=10m
```

Keep the model name already configured for RedSage, and the existing Ollama host/port. `OLLAMA_KEEP_ALIVE` is optional; choose a duration suitable for available RAM/VRAM. Use `SOC_AI_INVESTIGATION_ENGINE=legacy` to revert to V1 for new investigations. Do not change engine mid-investigation: a running dossier retains its engine marker. The existing `force_new`/manual investigation mechanism is required to re-investigate a previously completed alert; otherwise the stored report is returned, regardless of engine. Do not delete historical checkpoints or audit data.

These defaults are starting values for Phase 8 benchmarking, not measured latency or throughput. The 300-second investigation budget begins at dossier creation, excludes AI job queue wait and subsequent response/playbook generation, and is not an OS-enforced hard real-time deadline. Existing SQLite/RAG/network operations and cleanup may take longer than their nominal allowance. An optional reserve is capped at one third of a shorter configured deadline. V2 uses bounded mode regardless of the old `AI_GRAPH_PROGRESS_MODE` default. Explicit `Limits` passed by callers still take precedence (bounded mode enforced). Initial planning has a maximum of four model attempts including its existing optional schema repair, and the global count reserves one final model call. Final report and Replanner do not automatically repair or retry model output. Actual model dispatch, including failures, is counted via Audit.

## StateGraph

`initialize → plan → select → investigate → review`

- Initialize: collect the triggering retained alert through LocalTools, no LLM and no type-specific baseline tool calls.
- Plan: use Phase 2 Triage/Planner and Phase 3 Validator/Task Queue. The actual planner may invoke preliminary reads and more than one LLM. A persisted accepted plan is not regenerated after checkpoint recovery.
- Select: Review Gate and Task Queue select a dependency-ready task using the AI-authored plan. Grant comes from known read-only LocalTools and the backend-scoped InvestigationInputs, not a rule-to-tool mapper. Candidate sources and tool decisions are derived from the model's task and the available sources. Existing per-incident agent/IP/time/argument validation still applies.
- Investigate: `AdaptiveInvestigator.run(..., assess=True)`, at most 3 tools per batch; tool execution, evidence storage, and Findings Board updates use existing Phase 4/5 interfaces. No separate Interpret LLM. For a revised plan, provide a bounded cross-version selection of evidence in addition to the current task evidence.
- Review: deterministic Phase 6 Review Gate; `CONTINUE` goes to select, `RETRY_TASK` reuses the current task lease, `REPLAN` goes to Replanner, `CONCLUDE` goes to final reporting. Maximum 3 batches per task/version by default (configurable; Phase 6 supported 4). A model call and time are reserved before each non-final stage.
- Replan: one model call per audited attempt, up to 2 attempts per incident; plan patches are validated transactionally. No automatic retry after a failed patch. A successful patch leads back to select; completed task status and historical findings remain intact.
- Conclude: use the bounded dossier packet, plan/task status and relevant historical AI findings and hypothesis assessments. Validate exact IDs against the factual evidence actually shown to the model; an AI assessment is not a fact. One model call at most; no additional language repair call. Invalid, unavailable or budget-exhausted final output becomes a safe `inconclusive` report with evidence preserved.
- Verify: reuse the V1 report schema, reference validation, hypothesis grounding, and existing verdict/analyst review policies. V2 conservatively returns `inconclusive` when a task/strategy remains unresolved or substantive policy limitations exist; retain original `model_verdict` for the analyst. Context truncation alone is not a hard downgrade, but remains disclosed and subject to review. No automatic remediation. This may increase inconclusive rates; measure it rather than treating fewer definitive verdicts as a performance improvement.
- Report: persist the existing dossier/report contract and add `investigation_engine=adaptive_v2` plus `performance` metrics. Existing API, Dashboard, Telegram and response suggestion paths are not rewritten; they keep consuming the existing report shape. V2 adds stage names to Audit; verify the real UI in Phase 8. Response recommendations have their own existing workflow and budget outside this investigation cap.

## Recovery and safety

The existing SQLite `SqliteSaver` stores primitive state with the incident ID as the thread ID. The Investigation Store remains authoritative for plan versions, task lease, audit, and evidence. A completed batch with a matching claim token is replayed from Audit if a crash happened before the graph checkpoint. An interrupted/orphaned model call is not silently dispatched again. Final report replay uses the original audited visible evidence packet. Existing leases and their expiry remain in effect; a process crash can delay recovery until lease expiry. Recovery is conservative and can produce an inconclusive partial result instead of continuing an ambiguous operation. Unknown or unexpected failures are recorded as failed dossiers by the existing failure path and require analyst review. No evidence database migration is added by Phase 7.

## Telemetry

`report.performance` and `investigation.summary.performance` record wall time from dossier creation, audit model and tool calls, batch and cache hit counts, replan attempts, summed model and tool duration, input/output token totals and sample counts, Ollama load/prompt evaluation/output evaluation duration when supplied, and cumulative time per audit stage. Summed tool time can exceed elapsed time with parallel batches. Missing Ollama metrics are left null (or measured over the available sample count); response generation after investigation and job queue wait are not included. The existing `common/ollama_client.py` now accepts optional `OLLAMA_KEEP_ALIVE` and retains native timing fields. It does not launch Ollama or allocate a new model per node.

## Validation performed for this package

- Compared the original graph and Ollama client Git blob hashes to the pinned GitHub commit, then edited only the intended integration points.
- Python bytecode compilation of modified Python files.
- Focused local contract smoke using actual SQLite Investigation Store from the available older source snapshot, actual Pydantic report schema and evidence packing, and stubbed LangGraph/Phase modules/model: checked graph route destinations, model-call reservation, terminal task fallback, report reference scope, final report replay without another model call, and telemetry. It is not a test of actual V2 Task Queue, actual LangGraph compilation/execution, real API integration or Ollama.
- No full test suite, live RedSage/Ollama, real dashboard/Telegram run, or performance benchmark was performed. The local environment does not contain the project's LangGraph dependencies or a live Ollama instance; the entire V2 repository was not available as a runnable local checkout. GitHub write access previously returned 403, so the files are provided for local application, not pushed remotely.

On the actual machine, Phase 8 starts with a single retained alert in each engine using a fresh manual investigation, then compares both result quality and resource metrics. Check the active report marker, source grants, checkpoint recovery and the response safety boundary before enabling V2 generally. A 180-second target is an experimental goal, not a verified result.
