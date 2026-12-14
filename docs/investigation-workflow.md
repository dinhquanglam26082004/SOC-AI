# Evidence-based investigation workflow

## Scope

The investigation engine in use is **adaptive V3**
(`agents/investigation_workflow_v3.py`): a single evidence loop around a shared
board of hypotheses and questions. It does not use LangGraph.

Engine selection has two settings:

| Setting | Value in use | Meaning |
| --- | --- | --- |
| `AI_WORKFLOW` | `langgraph` (default) | Historical name of the investigation entry point (`InvestigationGraph`); `legacy` selects the original single-pass agent. |
| `SOC_AI_INVESTIGATION_ENGINE` | `adaptive_v3` | Runs the V3 loop. `legacy` runs the earlier LangGraph graph, kept only for compatibility and the test suite. |

Sections below titled *Workflow*, *Version 2* and *Ten local tools*, and the
`AI_GRAPH_*` variables, describe the legacy LangGraph engine.

Wazuh remains the detection engine and assigns severity. Only records passing
`is_security_alert()` can enter the AI queue, including eligible Zeek detections
delivered through Wazuh. Ordinary Wazuh/Zeek logs are retained and searchable
without launching the model.

The workflow uses one local Ollama model (RedSage-Qwen3-8B-DPO). No endpoint shell, arbitrary
SQL, live process inspection, public threat-intelligence lookup or response
execution tool is provided. Recommendations require analyst review.

## Adaptive V3: initial hypotheses and evidence-driven questions

With `SOC_AI_INVESTIGATION_ENGINE=adaptive_v3`, the initial planning call receives
the supplied alert context (rule, entities and available raw-log excerpt), granted
scope, tool capabilities and partial source samples. The prompt requests
**2–4 competing hypotheses**, with at least one `malicious` and one `benign`
or `uncertain` explanation, matching the original prompt. The transport grammar requires at least two entries; local
validation rejects missing kinds and duplicate hypothesis IDs. The initial
`kind` remains tentative, not a verdict; final conclusions still follow evidence.

The AI derives concrete questions from these hypotheses and context gaps, then
chooses read-only tool calls to answer them. Later assessments keep the initial
hypothesis statements, update their evidence-based status, retain answered
questions, and may add questions for new evidence-driven gaps needed to conclude.
There is no separate hypothesis-rewriting stage or extra model call. The report
preserves the initial statements; assessment rationales remain in the audit and
question/task assessments.

The original assessment prompt requests malicious only with a supported malicious
hypothesis, benign only with a supported benign hypothesis and all malicious
hypotheses refuted, otherwise inconclusive. Answering every question does not
itself establish maliciousness or safety. Evidence-reference, corroboration,
authorization, source-limit and analyst-review checks still apply; insufficient
evidence remains `inconclusive`. This changes new planning/assessment calls, not
historical reports or stored hypothesis statements.

The active planning, assessment, brevity and final-round prompt constants
exactly match original commit `2794f89`: Vietnamese prose and `Text<=150 chars.`.
The 15:10-based prompt with a competing pair is a discussion-only version, not
the active prompt. The later pretrained/MITRE additions, English-only output
and 40-word target are not active. Evidence ordering, provenance display and
runtime records are retained. Local pair validation allows `benign` or
`uncertain` so it does not reject output permitted by the original prompt.

Reference packing allows at most 768 bytes and one third of the remaining
evidence allowance, so a guidance excerpt plus metadata can fit without taking
over the factual evidence budget. Prompt/context regression checks use mocked
models; passing them does not establish live-model reasoning quality.

## Workflow

New investigations default to `AI_GRAPH_PROGRESS_MODE=true`: there is no fixed
round, model-call, tool-call or overall elapsed-time budget. After two consecutive
tool rounds produce no new evidence the workflow stops with `no_new_evidence`;
a repeated review question may also stop the loop. A tool failure or incomplete
source remains visible and does not prove safety. Individual model and tool
requests still have timeouts; report validation allows one repair. LangGraph has
a high technical recursion guard. Scope, evidence, context and query limits remain.
Previously started investigations retain their saved settings. Set
`AI_GRAPH_PROGRESS_MODE=false` to use the numerical budgets documented below.

```text
security alert → scope/triage → investigate → local tools
                                  ↑             │
                                  └ review evidence ←┘
                                        ↓ when ready / budget reached
                              structured conclusion → safety verification → save report
```

The planner uses native Ollama `messages` and `tool_calls`. It is offered only
the deterministic alert-type tool set, and the same set is enforced at dispatch;
an unsupported model request is recorded as `tool_not_allowed`. Tool outputs and
log text are untrusted data. Final output uses an Ollama JSON Schema and Pydantic
validation. Unknown evidence references and any guidance citations in findings are rejected.
The transport schema omits string-length grammar constraints: Ollama 0.13.5
rejects large bounded repetitions when generating the grammar. The complete
Pydantic schema still validates all string lengths after generation; types,
required fields, enums and object structure remain in the transport schema.
One repair is allowed within the same model-call budget. Invalid or truncated
reports remain failures with diagnostics; no fabricated successful report replaces
them. A workflow that runs out of time before a conclusion can save a clearly
labelled `workflow_budget_stop` partial report with verdict `inconclusive`.

The verifier requires cited corroborating observations beyond the triggering
alert for a definitive verdict. Missing/error/truncated sources prevent a benign
verdict. A suspected DoS cannot become proven malicious DoS using these tools:
service impact and intent are not independently measured. Semantic truth cannot
be guaranteed by schema validation; analysts must inspect the linked evidence.
Confidence, when provided, is a model estimate, not calibrated probability.

### Version 2: hypotheses, review and analyst handoff

- Hypotheses have application-assigned `H-` IDs, `supporting`, `refuting`,
  `question` and status (`open`, `supported`, `refuted`, `inconclusive`). Unknown
  evidence IDs, guidance used to resolve an incident hypothesis, and the same
  evidence on both sides are rejected. Unmentioned existing hypotheses are
  retained rather than silently dropped.
- The planner can return a structured review decision with `need_more` and a
  concrete question. A code review gate runs before conclusion, can route back
  to the planner, and records its decision. Repeated questions and original
  configured limits or the no-new-evidence guard bound the loop. Review is part of the planner's
  existing model calls, not a mandatory additional model call every round.
- Authentication tool results include exact retained-record and confirmed
  attempt counts per agent, exact username and source IP, independent of the
  displayed row limit. Attempt counts use explicit SSH daemon auth-result lines
  or Windows 4624/4625 events; PAM and aggregate alerts remain evidence records
  but are not added as attempts. A strict earlier-failure/later-success flag
  does not assert compromise, and counts do not establish complete source coverage.
- Positive authorization is required for a benign conclusion. This installation
  has no trusted maintenance/authorization connector: successful authentication,
  a maintenance claim in a log, or no matching events cannot justify automatic
  benign. An analyst may record a separately verified benign assessment.
- Inconclusive, budget-limited, unresolved-hypothesis, incomplete-source and
  failed investigations are marked for analyst review. The Investigations page
  shows a paginated review queue, verification checklist and a review form.
  A review requires a decision, notes (20+ characters) and evidence IDs from the
  same investigation. It is recorded separately and does not rewrite the AI
  verdict, original report or source severity. The queue is cleared by explicit
  analyst review, not by merely opening the alert. New explicit retries of the
  same failed alert create a separate run according to existing retry rules.

The analyst interface follows the existing single-user, loopback deployment.
`actor=local-analyst` is an audit label, not an authenticated multi-user identity.
No response action is executed by review submission.

## Ten local tools

| Tool | Reads | Boundary |
| --- | --- | --- |
| `get_alert` | Triggering alert | Exact alert ID |
| `search_auth_events` | Retained authentication success and failure records | Exact agent; incident time window |
| `search_related_alerts` | Retained security alerts | Same agent/window |
| `search_zeek_connections` | Historical Zeek `conn` observations | Same agent/window; not live sockets/process ownership |
| `search_zeek_http` | Retained HTTP requests/responses | Exact host/method/status/UID; literal URI substring; no TLS decryption |
| `search_zeek_dns` | Retained DNS queries and answers | Exact query/rcode/UID; unusual names alone are not exfiltration proof |
| `search_file_changes` | Wazuh FIM `syscheck` records | Exact path; source who-data only, no invented actor |
| `search_privilege_events` | sudo/su records, including PAM companions | Separate source actor and target user; a request is not proof of command execution |
| `get_event_details` | Bounded original data for collected evidence | Same incident evidence ID, agent and window; no arbitrary paths or records |
| `search_runbook` | Existing local Chroma knowledge | Guidance only; never incident proof |

Search window is source event time ±15 minutes. The caller can narrow it but
cannot expand it or select another agent. Optional IP must match the original
alert's source/destination or agent address. Default 20, maximum 100 rows.
SQLite connections use `mode=ro`, `query_only` and a query progress deadline.
Runbook retrieval uses a bounded single-thread executor and timeout. A timed-out
retrieval can continue in that one thread; further retrieval reports busy instead
of creating more threads. Cached embedding weights are required at runtime;
`python -m rag.ingest` is the explicit setup/download step.

Tool outcomes distinguish `ok`, `empty`, `unavailable`, `error`, `truncated`.
Empty means no retained matches; it does not prove the source collected all
events, or that the host is safe. Authentication categorization uses rule groups,
decoder names and Windows event IDs. Unrecognized archive formats may require
additional normalization before the authentication tool can find them.

### Routing and evidence preparation

HTTP, DNS, connection, SSH, FIM and sudo alerts receive focused tool sets, with
`get_event_details` available for drill-down. Pure sudo events are read directly
by the privilege tool; the auth index may only include their PAM companions.
Generic malware signatures are not assumed to be file-change events.
Malformed tool JSON is rejected, not converted into an unfiltered query.

Searches return `total_matched`, `returned_count`, truncation and explicit retained-record
coverage. Counts obey the same agent/window/filters and query timeout. They do
not measure unique sessions or guarantee collection completeness. HTTP/DNS
tools query existing indexed event windows; no new runtime schema migration is
needed. Large windows can still reach the configured query deadline.

Model context prioritizes the trigger, requested details and observations from
different tools. Structured HTTP/DNS/FIM/privilege fields are preserved with
explicit excerpts. Full bounded evidence is available in the dossier. Runbooks
are placed in a separate `guidance` section; `allowed_factual_evidence_ids`
contains only supplied event observations. Report repair rebuilds the prompt
within the same budget and never offers guidance IDs as factual citations.
This reduces unsupported citations; it cannot verify the semantic truth of a
model claim. Invalid reports still fail visibly after the bounded repair.

### Tổng hợp và mẫu bằng chứng cho model local

`summarize_dns_activity` đếm các bản ghi DNS đã lưu theo agent, domain và cửa sổ
thời gian đã chọn. Tool lấy tối đa năm mẫu khác nhau, ưu tiên bản ghi đầu,
cuối, query dài nhất, phản hồi lỗi và NOERROR khi có; các mẫu này không đại diện
thống kê cho toàn bộ lưu lượng. Mỗi mẫu và bản tổng hợp giữ ID bằng chứng.

`search_auth_events` lưu thêm bằng chứng tổng hợp theo agent, khoảng thời gian,
IP nguồn và tài khoản được lọc. Số lần thử chỉ tính từ log `sshd` có kết quả xác
thực rõ ràng hoặc sự kiện Windows 4624/4625; PAM và alert tổng hợp được đếm riêng
như bản ghi, không cộng thành lần thử. Thống kê không khẳng định việc thu thập
đầy đủ. Các trang hiển thị chi tiết khác nhau của cùng phạm vi không tạo thêm
một bản tổng hợp mới.

Context ưu tiên cảnh báo gốc, tổng hợp và sau đó là các mẫu từ các tool. Tổng
hợp DNS, TCP và xác thực giữ phạm vi, đơn vị, các trường thiếu và giới hạn khi
được rút gọn. `context_coverage` đếm số mục bằng chứng trong hồ sơ đã đưa vào
context, không phải tổng số log nguồn; `context_truncated` báo khi mục hoặc chi
tiết bị lược bớt. Nếu tổng hợp không vừa context thì không coi số liệu bị thiếu
là bằng không. Kết luận của AI vẫn cần đối chiếu nguồn và đúng phạm vi thời gian.

No process-tree tool is advertised: reliable process collection and indexed
queries must be implemented before such a tool can provide useful evidence.
No service restart or re-analysis of historical alerts is implied by editing
these files. To deploy the application changes while preserving this setup's
database volume and GPU configuration:

```powershell
docker compose -f docker-compose.yml -f data/local-runtime.compose.yml --profile app up -d --build --no-deps soc-ai-app
```

Start Docker Desktop first and allow active investigations to finish before
recreating the application. Manager/forwarder/Ollama rebuilds are not required
for this tool expansion. Validate real-model quality separately from mocked
tests; existing eight-case evaluation does not establish HTTP/DNS/FIM accuracy.

## Storage and restart

All three SQLite files live beside `RUNTIME_DB_PATH`, in the same persistent
directory/volume:

| File | Purpose |
| --- | --- |
| `soc_runtime.sqlite3` (or configured basename) | Existing logs, alerts, cases, AI jobs and new `investigation_event_index` metadata |
| `soc_investigations.sqlite3` | Investigation summaries/reports, evidence, tool/model audit, leases |
| `soc_checkpoints.sqlite3` | LangGraph checkpoints/pending writes; not an audit replacement |

Version 2 adds `authentication_facts` and the `authentication_facts_v1` migration
marker in the runtime DB. Existing data is backed up before the additive
migration. The audit DB adds `analyst_reviews` and an indexed pending-review
status, with its own pre-schema backup. No historical report is regenerated.

Open a database with DB Browser for SQLite. Audit tables are `investigations`,
`evidence`, `calls`, `leases`; JSON payload columns can be inspected/exported.
Original events remain in the main runtime DB. `event_time` and `collected_at`
are distinct. Evidence IDs are generated by application code, deduplicated by
source record and evidence type. Timeline entries use observed source timestamps.

The additive metadata migration backs up an existing runtime DB under
`backups/pre-log-index-*.sqlite3` before its first execution. Backfill and marker
are transactional and idempotent. Existing optimized log-query indexes are kept.
All stores/checkpoints use WAL and FULL synchronization. Back up live databases
with SQLite's backup API (or stop the app before copying DB + WAL files).

A recovered queued job resumes the same running investigation/thread ID and its
original time/call budgets. Completed tool/model calls replay saved results.
Interrupted read-only tool calls can repeat safely with deduplicated evidence;
an interrupted model call without a saved response fails explicitly to avoid
unaccounted regeneration. An explicit retry of a failed job creates a new
investigation, preserving prior audit. A saved completed report is reused if the
process died before committing the queue result. One app process/worker is
supported; do not run multiple app instances against the same databases.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `AI_WORKFLOW` | `langgraph` | `langgraph` or explicit `legacy`; no silent fallback |
| `AI_GRAPH_MAX_ROUNDS` | 3 | Maximum planning/tool rounds |
| `AI_GRAPH_MAX_MODEL_CALLS` | 4 | All planner, conclusion and repair calls |
| `AI_GRAPH_MAX_TOOL_CALLS` | 6 | Unique reserved tool calls, including initial alert read |
| `AI_GRAPH_TIMEOUT` | 900 | Total investigation wall-clock seconds, retained on restart |
| `AI_TOOL_TIMEOUT` | 15 | Per-tool seconds, capped by remaining investigation budget |
| `AI_GRAPH_CONTEXT_CHARS` | 9000 | Evidence context allowance; full evidence stays in audit |
| `AI_PLAYBOOK_ENABLED` | true | Retrieve the best-matching existing playbook after the durable report |

The planner reserves room for the conclusion and one repair. Therefore the
default four model calls often permit two planning rounds, rather than three.
The effective evidence context is also reduced according to the configured
Ollama context/prediction sizes and space needed by schemas/tool history. Whole
evidence summaries are omitted rather than cutting JSON in half. Omission is
reported as a coverage gap; the full records remain in the dossier. The character
estimate is conservative, not an exact tokenizer measurement.
`OLLAMA_TIMEOUT` also caps individual requests. Existing context/prediction/GPU
settings remain in effect. Concurrency is clamped to one for LangGraph.
Use `LANGGRAPH_STRICT_MSGPACK=true`, `LANGCHAIN_TRACING_V2=false`,
`LANGSMITH_TRACING=false`. Checkpoint serialization disables pickle and arbitrary
msgpack object revival. No remote tracing is configured.

Playbook lookup runs after the durable report and is outside the investigation
budget. It uses RAG to select the best-matching existing playbook, then returns
the source file verbatim. It does not call a model to generate or rewrite
playbooks or response actions. Benign and inconclusive reports do not select a
playbook, except a clearly identified suspected DoS may retrieve its dedicated
existing playbook while retaining the inconclusive verdict. If that playbook is
not indexed, no unrelated playbook is substituted. Lookup failure does not
erase or fail the saved investigation.
`AI_PLAYBOOK_ENABLED=false` disables lookup. The legacy workflow remains
available for controlled rollback.

## UI and API

Investigations shows the recorded stage, elapsed time, model/tool counters,
verdict, stop reason, hypotheses and unknowns. Evidence, tool history and model
call metadata load on selection in pages of 20, not on every timer tick.
The evidence list and its numbered links follow the earliest completed tool
return containing each ID, preserving that return's item order. Cached/repeated
returns do not duplicate or move an existing ID. Records without a matching
completed return remain inspectable at the end in collection insertion order.
An ordering revision keeps pagination and numbered links on one snapshot while
tools finish. Event timestamps remain visible; workflow evidence readers and
report timelines retain event chronology. No stored evidence IDs are changed.
The default **AI activity** tab appears above the report. It combines persisted
workflow steps and model/tool calls in chronological order. Expand an entry to
see a tool's documented purpose, query parameters, outcome, returned record
count, evidence IDs and duration. Model entries show which tools were requested.
While the selected investigation is running, the dossier refreshes every four
seconds. Open activity entries stay expanded during refresh. The purposes are
tool descriptions; they are not claimed to be the model's private reasoning.
Old investigations show only history that was actually recorded; missing stage
history is not reconstructed. An existing audit DB is backed up before adding
the `workflow_steps` table.
Models tab exposes call timing/state, while raw prompts/responses remain in the
local audit DB. Evidence and tool history may contain sensitive logs, as does
the existing local SOC UI. Keep the app's default loopback binding.

- `GET /api/alerts/{id}/investigation`: compact current run summary.
- `GET /api/investigations/{id}?section=activity|evidence|tools|models&limit=20&offset=0`:
  paginated dossier, maximum 100 rows.
- `/api/sources/status`: compact graph metadata only; no evidence history scan.
- `GET /api/investigations?limit=20&offset=0`: pending analyst reviews.
- `POST /api/investigations/{id}/review`: explicit analyst assessment; schema
  fields `decision`, `notes`, `evidence_ids`. Completed/failed runs only; rejects
  evidence outside the run. Historical reviews remain in `analyst_reviews`.
- Existing retry, claim, cooldown and finish semantics remain in place.

## Deploy and roll back

For a normal checkout using the standard bind-mounted data directory:

```powershell
docker compose --profile app build soc-ai-app
docker compose --profile app up -d --no-deps soc-ai-app
docker compose logs --tail 80 soc-ai-app
```

Use the **same Compose override files as the current installation**. This
workstation uses `-f docker-compose.yml -f data/local-runtime.compose.yml` to
retain the existing named runtime volume and GPU settings. Do not replace that
volume with a new empty `data/` database. No Manager/forwarder rebuild or Agent
re-enrollment is required for this workflow change.

Rollback: set `AI_WORKFLOW=legacy` in `.env` and recreate only `soc-ai-app` with
the same Compose files. This stops using the graph; additive tables/audit remain
available. It does not retroactively rerun completed alerts or erase audit.
Use a pre-migration backup only if database restoration is deliberately required,
with app and ingestion stopped. Do not run reset scripts to roll back.

## Validation

`tests/test_investigation_graph.py` uses synthetic events, temporary databases and
mock model responses only. Coverage includes scope/row limits, both auth outcomes,
unavailable/empty/truncated sources, guidance classification, call/time budgets,
schema repair/fabricated IDs, restart recovery, interrupted model refusal,
deduplication, API pagination and playbook failure isolation. Existing ingestion,
optimized log query and timeseries tests must pass as well.

Model quality and actual investigation latency are separate from mocked tests.
No synthetic alert is injected into production by this test suite.

Standalone UI rendering checks: `node tests/test_investigation_ui.cjs`.

See the [25 October validation record](langgraph-validation.md) for actual test,
local-model and rollout results.

For the version 2 evaluation suite and its limits, see
[high-priority improvements](investigation-priorities.md).

## Định tuyến tool theo loại cảnh báo (AI_TOOL_ROUTING)

Mặc định `AI_TOOL_ROUTING=true`. `agents/investigation_profiles.py` phân loại cảnh báo
(DNS tunneling, xác thực, web, quét/DoS, FIM, rootkit, leo thang đặc quyền) và chỉ đưa cho
model các tool thuộc nhóm đó cộng `search_related_alerts`, `get_event_details`, `search_runbook`.
Cảnh báo không nhận diện được vẫn nhận đủ mọi tool.

Với DNS tunneling (rule 100151–100157, 100181, 100183, nhóm `zeek_dns_anomaly`/`zeek_dns_tunneling`
hoặc MITRE T1071.004), trước khi model lập kế hoạch hệ thống tự chạy:
`summarize_dns_activity` trên domain cha của query kích hoạt, `search_zeek_dns` lọc theo
`domain_suffix` và IP nguồn, và `compare_dns_baseline` (10 phút trước so với 10 phút quanh cảnh báo).
Các bước này được đánh dấu `automatic` trong `tool_outcomes`.

Lý do: với `OLLAMA_NUM_CTX=4096`, schema của toàn bộ 15 tool vượt quá context nên phần bằng chứng bị
ép về 800 ký tự; model chỉ thấy các query PTR/NTP cũ tới gateway và bỏ sót query tunnel.
Khi prompt quá chật, báo cáo ghi `policy_adjustments` đề nghị tăng `OLLAMA_NUM_CTX`.
