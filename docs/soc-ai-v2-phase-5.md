# SOC-AI V2 · Phase 5 — Incremental Findings Board

Base commit: `e5861d81f8d5d673b8c022b7f4b724d9943eafb1`. Phase 1–3 and the Phase 4 tool executor are unchanged. The existing `AdaptiveInvestigator.run(checkpoint)` API is preserved. Opt in to the Phase 5 decision using `assess=True` (the V2 workflow in Phase 7 should enable this option).

```python
from agents.investigation_investigator import AdaptiveInvestigator
from agents.investigation_findings import FindingsBoard

investigator = AdaptiveInvestigator(inputs)
board = FindingsBoard(inputs)
# checkpoint is the active Task Queue lease, not a new lease per batch.
result = investigator.run(checkpoint, assess=True)
view = board.task_projection(checkpoint["plan_version"], checkpoint["task_id"])
```

Each assessed batch makes at most one new LLM call. The structured decision combines `actions` (maximum 3) and `assessment` (findings, hypothesis assessments, open questions and a proposed task outcome). The task projection selects prior task evidence; the context builder includes only a bounded subset, and reduces offered tool metadata if necessary to make room for evidence. A model selection can be replayed only for the same context/grant/data revision; the assessed selection namespace is separate from legacy Phase 4. No standalone Interpret call is introduced.

`FindingsBoard` projects the completed `task_batch` audit record into `findings_batch`, retaining tool status, evidence provenance and guidance separately. Ingesting the same batch is idempotent. Raw evidence stays in Investigation Store. An interrupted projection can be recovered by replaying `board.ingest_batch(batch_id)` against the completed audit entry. Collection alone never establishes support/refutation.

`record_assessment` validates the audited model output, task/plan, evidence IDs actually visible in the audited prompt, and factual evidence type. Findings and hypothesis statuses are proposed by AI and validated structurally, not automatically inferred from the alert type. A completed proposal needs factual completion references and no open task questions; terminal proposals cannot request additional tools. `inconclusive` requires a reason. The caller must still decide and persist `queue.finish(...)` after checking the task criteria, remaining budget, lease and any evidence conflicts. A successful or empty tool batch, or a missing assessment, does not complete a task.

`task_projection` exposes deduplicated facts, findings, latest assessment per hypothesis, open questions, proposed outcome and recent action provenance. Assessments are scoped by plan version and task. Cross-task evidence and cross-version aggregation, conditional replanning, final verdict, hard incident budgets and LangGraph integration remain Phase 6–7 work. Existing `main` and `SOC-AI-V2` are not modified by this package until the user applies it.

Validation: Python syntax and patch applicability against the exact base investigator blob; no live Ollama/RedSage inference, benchmark or full integration test performed. Check the compact model output against the local Ollama JSON grammar/token limit in Phase 7–8. Do not treat proposed task outcomes as final incident verdicts.
