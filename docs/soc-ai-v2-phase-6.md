# SOC-AI V2 · Phase 6 — Conditional Review & Incremental Replanning

Base: V2 commit `e5861d81f8d5d673b8c022b7f4b724d9943eafb1` plus `SOC-AI_Phase5_Integrated.zip`. Apply Phase 5 before this package. V1 graph, Phase 1–3 initial planning, and read-only tool execution are unchanged. The revised plan schema permits up to 8 retained + new tasks, while the initial Planner still permits at most 4. The existing triage cap of 4 hypotheses and 4 gaps remains unchanged.

## Integration contract for Phase 7

```python
from agents.investigation_review import ReviewGate
from agents.investigation_replanning import ConditionalReplanner
from agents.investigation_investigator import AdaptiveInvestigator

review = ReviewGate(inputs)
replanner = ConditionalReplanner(inputs)
# Between leases:
decision = review.idle()
# CONTINUE: caller claims a task with queue.claim(lease_seconds=...).
# With an active checkpoint, run one assessed batch:
batch = AdaptiveInvestigator(inputs).run(checkpoint, assess=True)
decision = review.after_batch(checkpoint, batch["batch_id"])
# RETRY_TASK: reuse the SAME active checkpoint for another assessed batch.
# CONTINUE: current lease was finished; claim the next task.
# REPLAN: no active lease; invoke only using the audited gate ID.
if decision["route"] == "REPLAN":
    patch_result = replanner.run(decision["gate_id"])
    # On success call review.idle() again, then claim from the new plan.
    # On failure do not automatically retry: retain plan and proceed to Conclude
    # or explicitly reconsider the remaining budget and unresolved questions.
# CONCLUDE: move to the final evidence-grounded report, not a default benign verdict.
```

The example illustrates separate entry points, not a complete runnable orchestration loop. Phase 7 owns the caller, recovery, final report, and global deadline. Only use `after_batch` while the current lease remains valid. It validates the durable batch against the current claim token; old Phase 4/5 batch records without that token are historical only. A caller recovering after task completion should use `idle()` rather than replay `after_batch` on the expired/finished lease. If `claim()` returns no task after a `CONTINUE` decision (e.g., source status changed), call `idle()` again. Avoid running two workers for the same incident.

## Review Gate

No model call. A normal completed task moves to the next ready task. An assessed terminal proposal requires audited factual references for completion; a successful/empty batch alone is not completion. `replan_reason` and `replan_evidence_ids` are optional AI fields, validated against the evidence actually shown to the model; they trigger a strategy change only with a terminal task proposal. Replan also becomes eligible when unfinished tasks are blocked or an original knowledge gap is uncovered. Repeated queries without additional evidence or a new successful normalized query, or the default limit of 4 batches per task/version, produce an inconclusive task. `max_batches` is configurable (1–10). The gate reserves one model call for conclusion in bounded mode and checks the existing audit counters/time. It permits an assessment-only next round if tool slots are exhausted but a model slot remains; the investigator still enforces its tool budget. No hardcoded incident-type routing.

## PlanPatch

The LLM receives the current plan status, existing hypothesis/gap IDs, source availability, bounded evidence, latest task assessment summaries, reason for replanning, and remaining budget. It returns `add`, `update`, `remove`, `new_hypotheses`, `new_gaps`, and `reason`. Updates replace only the selected pending/blocked task, not the whole plan. No more than one new hypothesis and two new gaps per patch. Existing completed/inconclusive tasks are immutable, including terminal status and attempt count. New IDs cannot reuse historical task IDs. The validator checks references, sources, duplicate task signatures, cycles, and budget. Removed tasks and all previous findings stay in the old version/Audit. The transaction creates a new version, supersedes old pending/blocked tasks and journals the accepted patch atomically. If current authorization changed such that a retained task's original source is no longer permitted, patch validation fails safely; no automatic widening of scope.

A maximum of 2 replan attempts per incident (configurable 0–2) is enforced via Audit, including failed attempts. One new LLM call per attempt, no automatic repair call. Existing `progress_mode` retains its open global model/tool counters, but the local batch/replan caps still apply. In bounded mode, the model reservation leaves one model call for final conclusion. `history_evidence_ids()` exposes a bounded selection of factual IDs across plan versions for future caller use. Old Findings Board records remain intact; the per-task projection is version-scoped. Phase 7 must supply relevant cross-version evidence when warranted and aggregate/verify all report references; do not assume every historical finding remains applicable to an updated task.

## Validation and limits

Phase 6 does not switch the live StateGraph. No live Ollama, full test suite, or benchmark in this package. Validate the model's structured output in Phase 7–8. The adapter uses existing private Task Queue transaction helpers (`_plan`, `_state`, `_recover`, `_budget`, `_snapshot`) from the pinned version to avoid a schema migration or duplicated scheduling. Review routing, patch validation and application are not an incident verdict. An insufficient context, invalid patch or exhausted budget must be reported, not compensated by fabricated evidence or a forced conclusion.

Focused local smoke check: Python compilation and a SQLite fixture using the existing V1 Audit Store with a small adapter matching Phase 3 queue helpers and a deterministic model reply. The check covered REPLAN routing, accepted new plan version, preservation of a completed task, scheduling of the new task, rejection of the stale gate and repeated-information detection. This is not a test of the actual V2 Task Queue or live model.
