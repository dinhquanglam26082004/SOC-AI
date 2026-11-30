# SOC-AI V2 · Phase 8 — Evaluation & Optimization

Base: Development commit `5807fe8c4d4f756cdc458a620798a7275d8e478e` after Phase 7. This package adds evaluation only. It does not change the investigation graph, tool grants, policies, databases, or model. No synthetic performance numbers are presented as measured results.

## Quick start (Windows PowerShell)

Run from the SOC-AI repository root, on the same Python environment that runs the project. Make sure Ollama and the configured RedSage model are available. If the project requires Docker, run inside the equivalent service environment with the repository available. Stop concurrent investigation jobs for fair measurement, but do not delete logs, unload the model, or change production data.

1. Validate fixtures and settings without calling Ollama:

```powershell
.\.venv\Scripts\python.exe -m evaluation.run_phase8 --case auth_failure_then_success --repeats 1 --output evaluation/results/preflight
```

2. First run one small paired smoke benchmark (two real investigations total). Use a new output path for each run:

```powershell
.\.venv\Scripts\python.exe -m evaluation.run_phase8 --case auth_failure_then_success --repeats 1 --live --include-report --output evaluation/results/smoke01
```

If your virtual environment is already activated, replace `.\.venv\Scripts\python.exe` with `python`. The runner selects V1 and V2 itself; no `.env` engine switch is necessary. The `--live` flag is required for inference. The first command only validates fixtures and writes metadata. For a V2-only smoke, add `--engine adaptive_v2`.

3. Once both engines produce reports, run the four detection-only synthetic examples (24 runs at three repeats):

```powershell
.\.venv\Scripts\python.exe -m evaluation.run_phase8 --case dos_without_impact --case auth_failure_then_success --case dns_detection_only --case rootkit_detection_only --repeats 3 --live --include-report --output evaluation/results/synthetic01
```

Do not interpret these four as replications of the report's four confirmed lab scenarios. Their expected conclusion is inconclusive because they lack decisive supporting evidence. Other built-ins include ambiguous authentication, missing source, untrusted log instructions, unknown rule and corroborated synthetic malware. Running without `--case` selects all 11 built-ins; do not do this before the smoke succeeds.

## Real lab comparisons

Copy `evaluation/phase8_manifest.example.json` to `evaluation/phase8_manifest.local.json`. Supply each raw Wazuh alert and its retained logs as a JSON array or JSONL file, relative to the manifest. No active attack execution is performed. For Wazuh archives preserve `_soc_stream: "archives"` when appropriate to the source format. Use `trigger_index` (zero-based) for the actual security alert, not a telemetry record. Include only authorized, sanitized lab data. Label `expected_verdict` as `malicious`, `benign`, `inconclusive`, or null for unlabeled; give independent evidence in `ground_truth_basis`. `required_event_indexes` is an optional list of indispensable observed event indexes, not expected tool names. `expected_tool` is optional and diagnostic only; alternative suitable tools are valid. The example manifest is intentionally unfilled and will not run until the data files exist.

```powershell
.\.venv\Scripts\python.exe -m evaluation.run_phase8 --manifest evaluation/phase8_manifest.local.json --repeats 3 --live --include-report --output evaluation/results/lab01
```

Select individual case IDs with repeated `--case`. To reproduce the four historical scenarios only, select `dos_lab`, `ssh_lab`, `dns_lab`, `rootkit_lab`. The authorized benign example is included separately; its label must not be inferred from missing events or from a benign claim in logs. The project has not demonstrated an independent authorization source for a definitive benign verdict; mark the expectation according to the evidence actually available to the model and describe any discrepancy between real-world ground truth and observable evidence. No real historical log export accompanies this package. The historical 183-second average reported earlier is a reference, not a comparable baseline unless data and machine conditions match.

## Fairness and measurement

- Both engines receive the same mapped records and explicit bounded `Limits`: defaults 300 seconds, 10 model calls, 12 tool calls, 15 seconds/tool, 3 legacy rounds, 9,000 context chars. V2 retains its own batch/replan/reserve rules. Override with CLI arguments. This is a matched-budget comparison, not a recreation of legacy native unlimited/progress-mode behavior. Same model (configured `OLLAMA_MODEL` or `--model`), Ollama options and RAG installation. Record CPU/GPU/RAM/VRAM, Ollama version/model quantization, knowledge corpus version, concurrent workload and deployment settings manually in the lab notes; the runner records CPU count/platform/model/config and Git commit but cannot certify them all.
- New EventStore, InvestigationStore and checkpoint SQLite per run; no production writes or alert queues. Model residency and RAG caches may persist across runs. Alternate engine order across paired repeats; no simultaneous model dispatch. Query `/api/ps` immediately before/after each investigation. `resident`, `not_listed`, `unknown` are observational labels, not controlled cold/warm measurements (aliases and concurrent activity can affect them). For genuinely cold/warm experiments, use a dedicated Ollama instance and document/reset residency externally. Never unload a shared production model for benchmarking. Keep cold and warm cohorts separate.
- `seconds` measures the investigation invocation, including internal graph/report work, excluding ingest, status probes, queue wait and subsequent response/playbook or Telegram. Dossier wall time is recorded separately. Summed model/tool duration is audit duration, not necessarily critical-path latency; parallel tool time may exceed wall time. Missing native Ollama token/timing fields remain null with sample counts.
- Count completed workflows separately from nonfallback reports and correct verdicts. Do not celebrate lower latency obtained by timeout or early inconclusive outcomes. Report accuracy among completed labeled cases and correct results per attempted labeled run. With three repeats use mean/median/range; p95 is withheld below 20 samples. Record paired differences only where both engines complete, with a separate nonfallback and matched-residency subset. Read dataset/case-specific groups rather than pooling incomparable evidence.

## Outputs and analysis

`metadata.json` contains config, case fingerprints and planned runs. `runs.jsonl` is flushed after each completed benchmark attempt; `runs.csv` is convenient for analysis. `summary.json` contains grouped metrics and paired differences; `report.md` summarizes measured results. `analyst_review.csv` is intentionally blank for manual quality grading. When `--include-report` is enabled, JSONL also contains report, evidence and plan/task history for review. These may be sensitive; keep local, do not commit them or upload unredacted logs. Stopping a run preserves finished measurements and partial summary; rerun into a new directory, not over prior data.

Manual rubric: grade 0=wrong/missing, 1=partially adequate, 2=adequate; use N/A when not applicable. Grade relevance of plan, tool choices, evidence semantics, justification of final conclusion, and adaptation when the evidence required a strategic change. Compare original model verdict with verified verdict. Valid IDs only prove reference integrity; required-record coverage only measures selected evidence IDs, not semantic completeness. A new rule ID tests generalization only partially, not proof of zero mapping. To evaluate adaptive planning, inspect actual AI-generated tasks and plan patches; lack of Replan is not a failure when the initial plan suffices. Do not score Replan count as accuracy.

## Optimization decision after measurement

1. If model time dominates, inspect actual prompt/output token and load duration samples, then reduce duplicate context, improve schema/grammar compactness or model residency. Keep evidence/grounding validation intact. Re-run the same paired fixtures after each change.
2. If tool time dominates, inspect per-tool audit statuses and query indexes/cache. Distinguish summed time from elapsed time. Never remove scope validation or read-only execution.
3. If fallback, time exhaustion or unsupported verdicts dominate, examine stop reasons, raw vs verified verdict and analyst rubric before tuning budgets. A shorter runtime with poorer evidence is not an improvement.
4. Benchmark the real four lab scenarios, an unseen rule, ambiguous and independently labeled benign cases. Check UI/Telegram, checkpoint recovery and human review separately on the actual deployment. No automatic mitigation or attack generation in this benchmark.

The Phase 8 target remains 180 seconds, with a 300-second nominal budget. Both are design targets. The report's actual performance, throughput and accuracy must come from running the scripts on the real RedSage machine. No live model or full LangGraph integration test was run while preparing this package.
