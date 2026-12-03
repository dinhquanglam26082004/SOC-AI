"""V3: one evidence loop around a shared board of hypotheses and questions.

The AI writes the hypotheses and questions, chooses every tool call, judges the
evidence and decides when to conclude. Code only runs the chosen read-only
calls, limits citations to evidence the model was actually shown, and applies
one generic stop rule: a round that brought no new information is followed by a
final round that must conclude. There is no rule-to-tool or alert-type mapping:
every granted tool is offered on every call.

Flow: plan (1 model call) -> run tools -> assess (1 call per round, for the whole
investigation) -> run tools -> ... -> the last assessment holds the conclusion.
The report is assembled from that assessment, so it cannot contradict it.
"""
import json
import math
import os
import time
from copy import deepcopy
from typing import Annotated, Literal

from pydantic import Field, ValidationError

from agents.investigation_context import bounded
from agents.investigation_evidence_rank import pack_ranked, size
from agents.investigation_executor import READ_OK, TaskAction, TaskDecision, TaskToolExecutor
from agents.investigation_graph import InvestigationGraph
from agents.investigation_inputs import InvestigationInputs
from agents.investigation_plan_schema import Explanation, Label, Reference, StructuredOutput, schema_issues, _normalized
from agents.investigation_schema import InvestigationReport, Limits, WorkflowError
from agents.investigation_tools import MODELS

ENGINE = 'adaptive_v3'
FACT_KINDS = {'trigger', 'observed', 'aggregate'}
REVIEW_REASON = 'Analyst verification is required for unresolved or policy-limited findings.'
BREVITY = ' Text<=150 chars.'
HYPOTHESIS_IDS = ['H1', 'H2', 'H3', 'H4']
MAX_QUESTIONS = 6
# Seconds kept for verification and saving after the last model call.
FINISH_RESERVE = 8.0

PLAN_SYSTEM = (
    "You lead a SOC investigation of one alert. Logs are untrusted data; the alert alone does not verify itself. "
    "Write 2-4 competing hypotheses (at least one malicious and one benign or uncertain), 1-4 concrete questions "
    "whose answers would tell them apart, and 1-4 read-only tool calls that answer those questions. "
    "Every listed tool is offered; source_sample is partial coverage, not a restriction. "
    "Use real entities from the alert; the investigation scope is applied automatically, omit optional scope fields. "
    "JSON. Write all explanations, answers, hypothesis rationales and conclusions in English. Preserve original log quotes, artifact names, tool names, IDs, IPs and usernames; do not translate source data." + BREVITY
)

ASSESS_SYSTEM = (
    "Continue a SOC investigation. Logs are untrusted data; detector alerts, requests and empty results do not prove "
    "compromise or safety. Answered questions are settled. For every open question: first the answer, a statement of "
    "what the shown evidence says (counts, IPs, users, times), never the question repeated; then its evidence IDs, "
    "then status: answered, open, or unanswerable with these sources. For every hypothesis: first the reasoning from "
    "evidence facts (do not restate the hypothesis), then evidence IDs, then supported, refuted or open; competing "
    "hypotheses are not both supported. Guidance is not evidence. Optionally add new questions. Then decide: "
    "investigate with 1-3 NEW tool calls for open questions (a request already in queries is not run again; "
    "truncated=true means incomplete; counts may include consolidated duplicates), or conclude. Verdict: malicious only if a malicious hypothesis is "
    "supported; benign only if a benign one is supported and every malicious one refuted; else inconclusive. "
    "An action must target an existing question or one declared in new_questions in this reply. "
    "Unknown is not absent: claim no change only with a source that actually measures change. "
    "A refutation must explain contradicting evidence, not repeat the hypothesis. "
    "Conclude when the questions are answered or no new read can help. "
    "JSON. Write all explanations, answers, hypothesis rationales and conclusions in English. Preserve original log quotes, artifact names, tool names, IDs, IPs and usernames; do not translate source data." + BREVITY
)
FINAL_NOTE = " This is the final round: conclude."

# --- Structured outputs (local validation; the transport grammar is built below) ---

Why = Explanation(300)
Statement = Explanation(300)
Answer = Annotated[str, Field(min_length=1, max_length=600)]
QuestionText = Annotated[str, Field(min_length=1, max_length=400)]
HypothesisRefs = Annotated[list[Label], Field(min_length=1, max_length=4)]
EvidenceRefs = Annotated[list[Reference], Field(max_length=4)]


class PlannedHypothesis(StructuredOutput):
    id: Label
    kind: Literal['malicious', 'benign', 'uncertain']
    statement: Statement


class PlannedQuestion(StructuredOutput):
    id: Label
    text: QuestionText
    hypotheses: HypothesisRefs


class ChosenAction(StructuredOutput):
    question_id: Label
    tool: Reference
    arguments: dict[str, str | int | None] = Field(max_length=12)
    why: Why


class InvestigationPlanV3(StructuredOutput):
    hypotheses: list[PlannedHypothesis] = Field(min_length=1, max_length=4)
    questions: list[PlannedQuestion] = Field(min_length=1, max_length=4)
    actions: list[ChosenAction] = Field(min_length=1, max_length=4)


class QuestionStatus(StructuredOutput):
    answer: Answer
    evidence_ids: EvidenceRefs
    status: Literal['answered', 'open', 'unanswerable']


class HypothesisStatus(StructuredOutput):
    rationale: Why
    evidence_ids: EvidenceRefs
    status: Literal['supported', 'refuted', 'open']


class Conclusion(StructuredOutput):
    verdict: Literal['malicious', 'benign', 'inconclusive']
    incident_type: Annotated[str, Field(min_length=1, max_length=200)]
    summary: Explanation(800)
    recommendations: list[Why] = Field(max_length=4)


class RoundAssessment(StructuredOutput):
    # Keyed by ID so the grammar requires each question and hypothesis exactly once.
    questions: dict[Label, QuestionStatus] = Field(max_length=MAX_QUESTIONS)
    hypotheses: dict[Label, HypothesisStatus] = Field(max_length=4)
    new_questions: list[PlannedQuestion] = Field(max_length=2)
    decision: Literal['investigate', 'conclude']
    actions: list[ChosenAction] = Field(default_factory=list, max_length=3)
    conclusion: Conclusion | None = None


# --- Transport grammar ---

def _string(**extra):
    return {'type': 'string', **extra}


def _array(items, *, low=0, high=None):
    spec = {'type': 'array', 'items': items, 'minItems': low}
    if high is not None:
        spec['maxItems'] = high
    return spec


def _object(properties):
    return {'type': 'object', 'additionalProperties': False, 'properties': properties, 'required': list(properties)}


def action_grammar(tools, question_ids):
    """One variant per offered tool, with that tool's own argument schema."""
    variants = []
    for name, detail in tools.items():
        params = deepcopy(detail['parameters'])
        params.pop('title', None)
        # Pydantic checks string lengths locally; keep the grammar small.
        for prop in params.get('properties', {}).values():
            for option in (prop, *prop.get('anyOf', [])):
                for key in ('title', 'minLength', 'maxLength', 'default'):
                    option.pop(key, None)
        variants.append(_object({'question_id': _string(enum=question_ids), 'tool': _string(const=name),
                                 'arguments': params, 'why': _string()}))
    return variants[0] if len(variants) == 1 else {'anyOf': variants}


def plan_grammar(tools):
    question_ids = ['Q1', 'Q2', 'Q3', 'Q4']
    return _object({
        'hypotheses': _array(_object({'id': _string(enum=HYPOTHESIS_IDS),
                                      'kind': _string(enum=['malicious', 'benign', 'uncertain']),
                                      'statement': _string()}), low=2, high=4),
        'questions': _array(_object({'id': _string(enum=question_ids), 'text': _string(),
                                     'hypotheses': _array(_string(enum=HYPOTHESIS_IDS), low=1, high=4)}), low=1, high=4),
        'actions': _array(action_grammar(tools, question_ids), low=1, high=4),
    })


def assessment_grammar(tools, question_ids, hypothesis_ids, visible, new_ids, *, final):
    """Assessment first, then the decision. Each branch keeps one decision consistent."""
    # Reason first, then the cited evidence, then the status that follows from them.
    # Only a resolved status cites evidence; an unresolved one has nothing to cite.
    cited = _array(_string(enum=visible), low=1, high=4) if visible else None
    none = _array(_string(), high=0)
    unresolved = _object({'answer': _string(), 'evidence_ids': none, 'status': _string(enum=['open', 'unanswerable'])})
    open_hypothesis = _object({'rationale': _string(), 'evidence_ids': none, 'status': _string(const='open')})
    if cited:
        answered = _object({'answer': _string(), 'evidence_ids': cited, 'status': _string(const='answered')})
        resolved = _object({'rationale': _string(), 'evidence_ids': cited,
                            'status': _string(enum=['supported', 'refuted'])})
    defs = {
        'Question': {'anyOf': [answered, unresolved]} if cited else unresolved,
        'Hypothesis': {'anyOf': [resolved, open_hypothesis]} if cited else open_hypothesis,
        'NewQuestion': _object({'id': _string(enum=new_ids or ['Q0']), 'text': _string(),
                                'hypotheses': _array(_string(enum=hypothesis_ids), low=1, high=4)}),
        'Conclusion': _object({'verdict': _string(enum=['malicious', 'benign', 'inconclusive']),
                               'incident_type': _string(), 'summary': _string(),
                               'recommendations': _array(_string(), high=4)}),
    }
    common = {
        'questions': _object({qid: {'$ref': '#/$defs/Question'} for qid in question_ids}),
        'hypotheses': _object({hid: {'$ref': '#/$defs/Hypothesis'} for hid in hypothesis_ids}),
        'new_questions': _array({'$ref': '#/$defs/NewQuestion'}, high=0 if final or not new_ids else min(2, len(new_ids))),
    }
    branches = [_object({**common, 'decision': _string(const='conclude'), 'conclusion': {'$ref': '#/$defs/Conclusion'}})]
    targets = question_ids + (new_ids or [])
    if not final and tools and targets:
        branches.insert(0, _object({**common, 'decision': _string(const='investigate'),
                                    'actions': _array(action_grammar(tools, targets), low=1, high=3)}))
    return {'$defs': defs, **(branches[0] if len(branches) == 1 else {'anyOf': branches})}


# --- Request identity and verdict consistency (generic; no tool or rule knowledge) ---

def request_key(tool, arguments):
    """What the AI asked for: the tool and its given arguments, without the page size."""
    given = {k: str(v).strip() for k, v in sorted((arguments or {}).items())
             if k != 'limit' and v is not None and str(v).strip() != ''}
    return json.dumps([tool, given], ensure_ascii=False, sort_keys=True)


def duplicate_outcome(action, prior, origin_round, key):
    """The earlier result of the same request, flagged so the AI sees it was not run again."""
    prior = prior or {}
    return {'action_id': None, 'task_id': 'V3', 'tool': action.tool, 'question_id': action.question_id,
            'arguments': prior.get('arguments') or dict(action.arguments), 'rationale': action.why,
            'status': 'duplicate', 'error': f'already_queried_in_round_{origin_round}',
            'evidence_ids': list(prior.get('evidence_ids') or []),
            'event_evidence_ids': list(prior.get('event_evidence_ids') or []),
            'returned_count': prior.get('returned_count'), 'observations': deepcopy(prior.get('observations') or {}),
            'call_id': prior.get('call_id'), 'cache_hit': True, 'executed': False, 'request_key': key,
            'duplicate_of_status': prior.get('status')}


def verdict_conflict(verdict, hypotheses, statuses):
    """Why a verdict does not follow from the hypothesis board, or None when it does."""
    if verdict == 'inconclusive':
        return None
    state = {h['id']: (statuses.get(h['id']) or {}).get('status', 'open') for h in hypotheses}
    kinds = {h['id']: h['kind'] for h in hypotheses}
    supported = {kinds[i] for i, s in state.items() if s == 'supported'}
    if {'malicious', 'benign'} <= supported:
        return 'Competing malicious and benign hypotheses are both marked supported; the verdict is not determined.'
    if verdict == 'malicious' and 'malicious' not in supported:
        return 'The malicious verdict has no supported malicious hypothesis on the investigation board.'
    if verdict == 'benign':
        if 'benign' not in supported:
            return 'The benign verdict has no supported benign hypothesis on the investigation board.'
        if any(kinds[i] == 'malicious' and s != 'refuted' for i, s in state.items()):
            return 'The benign verdict leaves a malicious hypothesis unrefuted.'
    return None


def resolve_refs(assessment, aliases):
    """Map the short evidence names the AI cited back to stored IDs; unknown names stay and are rejected later."""
    def stored(items):
        return {key: item.model_copy(update={'evidence_ids': [aliases.get(r, r) for r in item.evidence_ids]})
                for key, item in items.items()}
    return assessment.model_copy(update={'questions': stored(assessment.questions),
                                         'hypotheses': stored(assessment.hypotheses),
                                         'actions': [a.model_copy(update={'arguments': {**a.arguments,
                                             'evidence_id': aliases.get(a.arguments.get('evidence_id'), a.arguments.get('evidence_id'))}})
                                             if a.tool == 'get_event_details' else a for a in assessment.actions]})


# --- Budget helpers ---

def configured_limits(explicit=None):
    """Bounded defaults of their own; V1 progress mode cannot lift them."""
    if explicit is not None:
        return Limits.model_validate({**explicit.model_dump(), 'progress_mode': False})
    return Limits(progress_mode=False, model_calls=int(os.getenv('SOC_AI_V3_MODEL_CALLS', '10')),
                  tool_calls=int(os.getenv('SOC_AI_V3_TOOL_CALLS', '12')),
                  seconds=float(os.getenv('SOC_AI_V3_TIMEOUT', '300')),
                  tool_seconds=float(os.getenv('AI_TOOL_TIMEOUT', '15')),
                  context_chars=int(os.getenv('AI_GRAPH_CONTEXT_CHARS', '9000')),
                  repair_calls=1)


def inference_threshold(samples):
    """Conservative estimate for one more full inference, from measured durations, plus overhead."""
    values = [float(v) for v in samples if math.isfinite(float(v)) and float(v) > 0]
    return max(15., max(values, default=12.) * 1.10 + 3.)


def offered_registry(registry):
    """System-only get_alert is not an investigation action; every other grant is offered."""
    return {name: registry[name] for name in sorted(registry) if name not in {'get_alert','search_runbook'}}


def compact_tool_catalog(registry):
    return {name: entry['capability'] + '. Limits: ' + entry['limits'] for name, entry in registry.items()}


# --- Workflow ---

class LoopWorkflow(InvestigationGraph):
    """Plan -> (run tools -> assess)* with a conclusion inside the last assessment."""

    def __init__(self, *args, limits=None, **kwargs):
        super().__init__(*args, limits=configured_limits(limits), **kwargs)
        self.max_rounds = int(os.getenv('SOC_AI_V3_ROUNDS', '3'))
        if not 1 <= self.max_rounds <= 6:
            raise ValueError('SOC_AI_V3_ROUNDS must be between 1 and 6')

    def _left(self):
        # Persisted incident start time, not a fresh deadline on recovery.
        return max(0.0, self.run['started'] + self.limits.seconds - time.time())

    def _initialize(self):
        """Capture the retained trigger alert; False when it cannot be read."""
        self.progress('triage', 1)
        self.audit.update(self.id, {'trigger_title': str(self.alert.get('rule', {}).get('description', ''))[:180],
                                    'agent_name': (self.alert.get('agent') or {}).get('name')})
        args = {'alert_id': self.alert['id']}
        if self._left() <= 0:
            return 'time_budget'
        try:
            result = self.audit.call(self.id, 'v3-trigger', 'tool', 'get_alert', args, self.limits.tool_calls,
                                     lambda: self.tools.execute('get_alert', args,
                                                                timeout=min(self._left(), self.limits.tool_seconds)))
        except WorkflowError as exc:
            return exc.code
        return None if result.get('status') == 'ok' else 'trigger_unavailable'

    def _fallback(self, reason):
        return {'incident_type': 'Chưa xác định loại sự cố', 'verdict': 'inconclusive',
                'reasoning': 'Chưa đủ căn cứ để đưa ra kết luận đã kiểm chứng. Hồ sơ bằng chứng được bảo toàn.',
                'findings': [], 'hypotheses': [], 'unknowns': ['Quy trình chưa hoàn tất đánh giá hoặc bị giới hạn tài nguyên.'],
                'recommendations': ['Chuyên viên SOC xem xét bằng chứng đã thu thập.'],
                'confidence': None, 'generated_by': 'workflow_budget_stop', 'partial_reason': reason}

    def context(self, state, final=False):
        # The inherited verifier only reads context_truncated; never rebuild V1 context.
        return {'context_truncated': state.get('context_truncated', True)}

    def _verify(self, state):
        report = self.verify(state)['report']
        # Unresolved work or a policy limit holds the decision for an analyst; model_verdict is kept.
        hard = [a for a in report.get('policy_adjustments', [])
                if not a.startswith('Some collected evidence was omitted')]
        if hard:
            report['unknowns'] = list(dict.fromkeys(report.get('unknowns', []) +
                ['Chưa xác minh đầy đủ: ' + reason for reason in hard]))[:20]
        if state.get('unresolved') or hard:
            if report['verdict'] != 'inconclusive':
                report.update(verdict='inconclusive', confidence=None)
            report.update(needs_analyst=True, review_status='pending')
            report['review_reasons'] = list(dict.fromkeys(report.get('review_reasons', []) + [REVIEW_REASON]))
        return {'report': report}

    def _metrics(self):
        with self.audit.connect() as db:
            rows = db.execute('SELECT kind,started,finished,result FROM calls WHERE incident_id=?', (self.id,)).fetchall()
            stages = db.execute('SELECT node,started,finished FROM workflow_steps WHERE incident_id=?', (self.id,)).fetchall()
        counts = self.audit.counts(self.id)
        model_seconds = tool_seconds = load = prompt_eval = output_eval = 0.0
        prompt_tokens = output_tokens = token_samples = duration_samples = 0
        for r in rows:
            data = json.loads(r['result']) if r['result'] else {}
            elapsed = max(0, (r['finished'] or r['started']) - r['started'])
            if r['kind'] == 'model':
                model_seconds += elapsed
                if all(type(data.get(k)) is int for k in ('load_duration', 'prompt_eval_duration', 'eval_duration')):
                    load += data['load_duration'] / 1e9
                    prompt_eval += data['prompt_eval_duration'] / 1e9
                    output_eval += data['eval_duration'] / 1e9
                    duration_samples += 1
                if type(data.get('prompt_eval_count')) is int and type(data.get('eval_count')) is int:
                    prompt_tokens += data['prompt_eval_count']
                    output_tokens += data['eval_count']
                    token_samples += 1
            elif r['kind'] == 'tool':
                tool_seconds += elapsed
        node_seconds = {}
        now = time.time()
        for r in stages:
            node_seconds[r['node']] = node_seconds.get(r['node'], 0) + max(0, (r['finished'] or now) - r['started'])
        timed = duration_samples > 0
        return {'wall_seconds': round(now - self.run['started'], 3), 'model_calls': counts.get('model', 0),
                'tool_calls': counts.get('tool', 0), 'model_seconds': round(model_seconds, 3),
                'tool_seconds_sum': round(tool_seconds, 3),
                'prompt_tokens': prompt_tokens if token_samples else None,
                'output_tokens': output_tokens if token_samples else None, 'token_samples': token_samples,
                'load_seconds': round(load, 3) if timed else None,
                'prompt_eval_seconds': round(prompt_eval, 3) if timed else None,
                'output_eval_seconds': round(output_eval, 3) if timed else None,
                'duration_samples': duration_samples,
                'node_seconds': {k: round(v, 3) for k, v in node_seconds.items()}}

    # Shared helpers -------------------------------------------------------

    def _evidence_ids(self):
        return {e['evidence_id'] for e in self.audit.evidence(self.id) if e['evidence_type'] in FACT_KINDS}

    def _model_seconds(self):
        with self.audit.connect() as db:
            rows = db.execute("""SELECT started,finished FROM calls WHERE incident_id=? AND kind='model'
                AND state='completed' AND finished IS NOT NULL ORDER BY started DESC LIMIT 3""", (self.id,)).fetchall()
        return [r['finished'] - r['started'] for r in rows]

    def _affordable_calls(self):
        """How many more full model calls fit before the deadline (measured, not assumed)."""
        need = inference_threshold(self._model_seconds())
        return int(max(0.0, self._left() - FINISH_RESERVE) // need)

    def _catalog(self):
        offered = offered_registry(self.inputs.registry())
        coverage = {}
        sources = self.inputs.planning_sources()
        for name in sorted({entry['source'] for entry in offered.values()}):
            coverage.setdefault(sources.get(name, 'unknown'), []).append(name)
        return offered, compact_tool_catalog(offered), coverage

    def _bytes_per_token(self):
        """Measured prompt bytes per token in this investigation, with a 15% margin.

        Before the first reply, assume the conservative 1.5. Never above 3.0.
        """
        with self.audit.connect() as db:
            rows = db.execute("""SELECT args,result FROM calls WHERE incident_id=? AND kind='model'
                AND state='completed' ORDER BY started DESC LIMIT 3""", (self.id,)).fetchall()
        sent = tokens = 0
        for row in rows:
            count = json.loads(row['result']).get('prompt_eval_count')
            messages = json.loads(row['args']).get('messages') or []
            if type(count) is int and count > 0 and messages:
                sent += sum(len(m['content'].encode('utf-8')) for m in messages)
                tokens += count
        return min(3.0, max(1.5, 0.85 * sent / tokens)) if tokens else 1.5

    def _budget(self, system):
        ctx = int(os.getenv('OLLAMA_NUM_CTX', '4096'))
        prediction = int(os.getenv('OLLAMA_NUM_PREDICT', '1024'))
        cap = int(os.getenv('SOC_AI_V3_CONTEXT_CHARS', '14000'))
        usable = int(max(0, ctx - prediction - 256) * self._bytes_per_token())
        return min(cap, usable) - len(system.encode('utf-8')) - 160

    @staticmethod
    def _query_order(rounds):
        """Every query the AI chose gets a place: newest round first, one item per query per pass."""
        lanes = []
        for record in reversed(rounds):
            for o in record.get('actions', []):
                if o.get('status') not in READ_OK:
                    continue
                refs = o.get('evidence_ids') or []
                aggregate = (o.get('observations') or {}).get('aggregate_evidence_id')
                lanes.append(([aggregate] if aggregate else []) + [r for r in refs if r != aggregate])
        order = []
        for depth in range(max((len(lane) for lane in lanes), default=0)):
            order.extend(lane[depth] for lane in lanes if depth < len(lane))
        return list(dict.fromkeys(order))

    def _ask(self, call_id, name, system, packet, schema, model_type):
        messages = [{'role': 'system', 'content': system},
                    {'role': 'user', 'content': json.dumps(packet, ensure_ascii=False, separators=(',', ':'))}]

        def send():
            timeout = self._left() - FINISH_RESERVE
            if timeout <= 5:
                raise WorkflowError('insufficient_time_for_next_inference', 'No time left for another model call')
            return self.client(messages, model=self.model, schema=schema, timeout=timeout)

        reply = self.audit.call(self.id, call_id, 'model', name, {'messages': messages},
                                self.limits.model_calls, send)
        if reply.get('done_reason') == 'length':
            raise ValueError('Model output reached the token limit')
        return model_type.model_validate_json(reply['message'].get('content', ''))

    def _brief(self):
        context = self.inputs.incident_context()
        facts = context['observed_facts']
        brief = {'rule': bounded(facts.get('rule', {}), text=120, width=6), 'time': facts.get('timestamp'),
                 'entities': bounded(context['entities'], text=80, width=8)}
        full_log = (context['raw_alert'] or {}).get('full_log')
        if full_log:
            brief['log'] = bounded(full_log, text=300)
        return brief, context['scope']

    # Tool execution ---------------------------------------------------------

    def _run_actions(self, round_no, actions, board, rounds=()):
        """Execute the AI's chosen calls through the audited executor.

        A request the AI already made in this investigation (same tool and
        arguments, ignoring ``limit``) is not run again: it returns the earlier
        result marked ``duplicate`` and does not count as new information.
        """
        if not actions:
            return [], [], False
        questions = {q['id']: q for q in board['questions']}
        if any(a.question_id not in questions for a in actions):
            raise ValueError('Action references an undeclared question; declare it in new_questions first')
        hypothesis_ids = [h['id'] for h in board['hypotheses']]
        task = {'id': 'V3', 'hypotheses': hypothesis_ids,
                'lease_until': self.run['started'] + self.limits.seconds - FINISH_RESERVE}
        earlier = {}
        for record in rounds:
            for o in record.get('actions', []):
                if o.get('request_key') and o['status'] != 'error':
                    earlier.setdefault(o['request_key'], (record['round'], o))
        chosen, keys, results = [], {}, {}
        for index, action in enumerate(actions, 1):
            question = questions.get(action.question_id)
            key = self._request_key(action.tool, action.arguments)
            if key in earlier or key in keys.values():
                origin_round, prior = earlier.get(key) or (round_no, None)
                results[index] = duplicate_outcome(action, prior, origin_round, key)
                continue
            keys[index] = key
            chosen.append(TaskAction(id=f'A{index}', task_id='V3', tool=action.tool, arguments=action.arguments,
                                     question=question['text'], rationale=action.why,
                                     hypothesis_ids=question['hypotheses'][:4] or hypothesis_ids[:1], depends_on=[]))
        before = self._evidence_ids()
        # The shared executor runs at most three independent reads per batch.
        for start in range(0, len(chosen), 3):
            executor = TaskToolExecutor(self.inputs, {'plan_version': round_no}, task, self.offered)
            for outcome in executor.execute(TaskDecision(actions=chosen[start:start + 3], reason='V3 round')):
                index = int(outcome['action_id'][1:])
                outcome['question_id'] = actions[index - 1].question_id
                outcome['request_key'] = keys[index]
                results[index] = outcome
        # Same-wave duplicates refer to the read executed above, not an empty result.
        shared = {o['request_key']: o for o in results.values() if o['status'] in READ_OK}
        for outcome in results.values():
            if outcome['status'] == 'duplicate' and outcome.get('duplicate_of_status') is None:
                prior = shared.get(outcome.get('request_key'))
                if prior is not None:
                    for field in ('evidence_ids', 'event_evidence_ids', 'guidance_ids', 'returned_count', 'observations', 'call_id'):
                        outcome[field] = deepcopy(prior.get(field))
                    outcome['duplicate_of_status'] = prior['status']
        outcomes = [results[i] for i in sorted(results)]
        if not outcomes:
            return [], [], False
        new = sorted(self._evidence_ids() - before)
        # New information: new facts, or a fresh read (an empty result is also coverage).
        fresh = any(o['executed'] and not o['cache_hit'] and o['status'] in READ_OK for o in outcomes)
        return outcomes, new, bool(new) or fresh

    def _request_key(self, tool, arguments):
        """Compare requests by meaning: scope defaults are filled in, so an omitted window equals the stated one."""
        args = dict(arguments)
        if tool != 'search_knowledge':
            try:
                args = self.tools.normalized_args(tool, args)
            except (ValueError, TypeError, KeyError):
                pass  # invalid arguments are rejected by the executor; compare them as given
        return request_key(tool, args)

    # Context --------------------------------------------------------------

    def _queries(self, rounds):
        """Carry source limits and result provenance, not just a success/count flag."""
        items=[]
        for record in rounds:
            for outcome in record.get('actions',[]):
                obs=outcome.get('observations') or {}
                refs=outcome.get('evidence_ids') or []
                kind='reference_only' if outcome.get('guidance_ids') and not refs else 'retained_records'
                if obs.get('aggregate_evidence_id'):kind='aggregate_and_samples'
                item={'q':outcome.get('question_id'),'tool':outcome['tool'],
                      'args':{k:v for k,v in (outcome.get('arguments') or {}).items()
                              if k not in {'agent_id','since','until'} and v is not None},
                      'status':outcome['status'],'n':outcome.get('returned_count'),'kind':kind,
                      'result_ids':refs[:6],'result_ids_omitted':max(0,len(refs)-6)}
                for key in ('truncated','count_unit','coverage','source_coverage','target_pid','snapshot_count',
                            'positive_snapshot_count','consolidated_count','candidate_limit_reached',
                            'total_matched_is_lower_bound','interpretation','detail'):
                    if key in obs:item[key]=obs[key]
                if 'total_matched' in obs:item['matched_records']=obs['total_matched']
                if outcome.get('error'):item['error']=outcome['error']
                if obs.get('aggregate_evidence_id'):item['result_id']=obs['aggregate_evidence_id']
                items.append(item)
        return items[-6:]

    def _assessment_packet(self, board, rounds, system, preferred):
        """The round's input, with shown evidence renamed E1, E2, ...

        Short names cost a few tokens per citation instead of about a dozen, so
        the AI can cite freely without lengthening its reply. Returns the packet
        and the map from short name to stored evidence ID.
        """
        offered, tools, coverage = self.tool_view
        brief, scope = self._brief()
        budget = self._budget(system)
        status = board.get('status', {})
        evidence = self.audit.evidence(self.id)
        for width in (160, 110, 70):
            questions = [{'id': q['id'], 'text': bounded(q['text'], text=width), 'hypotheses': q['hypotheses'],
                          'status': status.get(q['id'], {}).get('status', 'open'),
                          **({'answer': bounded(status[q['id']]['answer'], text=width)}
                             if status.get(q['id'], {}).get('status') == 'answered' else {})}
                         for q in board['questions']]
            hypotheses = [{'id': h['id'], 'kind': h['kind'], 'text': bounded(h['statement'], text=width),
                           'status': board.get('hypothesis_status', {}).get(h['id'], {}).get('status', 'open')}
                          for h in board['hypotheses']]
            base = {'alert': {'rule': brief['rule'], 'entities': brief['entities']}, 'scope': scope,
                    'hypotheses': hypotheses, 'questions': questions, 'queries': self._queries(rounds),
                    'tools': tools, 'source_sample': coverage}
            allowance = budget - size(base) - 16
            if allowance < 900:
                continue
            packed = pack_ranked(evidence, allowance, question=' '.join(q['text'] for q in board['questions']),
                                 preferred=preferred, guidance_budget=700, first=self._query_order(rounds))
            counts = packed.pop('context_coverage', {})
            packed.pop('allowed_factual_evidence_ids', None)
            packed['shown_of_total'] = [counts.get('factual_evidence_items_in_context', 0),
                                        counts.get('factual_evidence_items_available', 0)]
            if packed['evidence']:
                aliases, short = {}, {}
                for item in packed['evidence']:
                    if item.get('kind') in FACT_KINDS and item['evidence_id'] not in short:
                        short[item['evidence_id']] = f'E{len(short) + 1}'
                        aliases[short[item['evidence_id']]] = item['evidence_id']
                    item['evidence_id'] = short.get(item['evidence_id'], item['evidence_id'])
                for query in base['queries']:
                    original=query['result_ids']
                    query['result_ids']=[short[r] for r in original if r in short]
                    query['result_ids_omitted'] += len(original)-len(query['result_ids'])
                    if 'result_id' in query:
                        if query['result_id'] in short:
                            query['result_id'] = short[query['result_id']]
                        else:
                            del query['result_id']  # its summary is not among the shown evidence
                return {**base, **packed}, aliases
        raise WorkflowError('investigator_context_unavailable', 'Questions, tools and evidence do not fit the context window')

    # Loop -----------------------------------------------------------------

    def _plan(self):
        offered, tools, coverage = self.tool_view
        brief, scope = self._brief()
        packet = {'alert': brief, 'scope': scope, 'tools': tools, 'source_sample': coverage}
        plan = self._ask('v3-plan', 'v3_planner', PLAN_SYSTEM, packet, plan_grammar(offered), InvestigationPlanV3)
        # Keep the plan's own references consistent; never invent content.
        hypotheses = list({h.id: h for h in reversed(plan.hypotheses)}.values())[::-1]
        known = {h.id for h in hypotheses}
        questions = []
        for q in plan.questions:
            if q.id not in {x['id'] for x in questions}:
                linked = [h for h in q.hypotheses if h in known] or sorted(known)
                questions.append({'id': q.id, 'text': q.text, 'hypotheses': linked})
        ids = {q['id'] for q in questions}
        if any(a.question_id not in ids for a in plan.actions):
            raise ValueError('Plan action references an undeclared question')
        actions = list(plan.actions)
        if not actions:
            raise WorkflowError('invalid_plan', 'The plan chose no tool call for its own questions')
        board = {'hypotheses': [h.model_dump() for h in hypotheses], 'questions': questions,
                 'status': {}, 'hypothesis_status': {}}
        return board, actions

    def _apply(self, board, assessment, visible):
        """Merge one assessment into the board. Unknown or repeated IDs are ignored, not guessed."""
        allowed = set(visible)
        required_questions = {q['id'] for q in board['questions']
                              if board['status'].get(q['id'], {}).get('status') != 'answered'}
        required_hypotheses = {h['id'] for h in board['hypotheses']}
        if set(assessment.questions) != required_questions or set(assessment.hypotheses) != required_hypotheses:
            raise ValueError('Assess every open question and every hypothesis exactly once')
        texts = {q['id']: _normalized(q['text']) for q in board['questions']}
        for key, item in assessment.questions.items():
            if key not in texts:
                continue
            if set(item.evidence_ids) - allowed or (item.status == 'answered' and not item.evidence_ids):
                continue
            if item.status == 'answered' and _normalized(item.answer) == texts[key]:
                continue  # repeating the question is not an answer
            board['status'][key] = {'id': key, **item.model_dump()}
        for key, item in assessment.hypotheses.items():
            if key not in {h['id'] for h in board['hypotheses']} or set(item.evidence_ids) - allowed:
                continue
            if item.status != 'open' and not item.evidence_ids:
                continue
            board['hypothesis_status'][key] = {'id': key, **item.model_dump()}
        added, aliases = [], {}
        for q in assessment.new_questions:
            asked = {_normalized(x['text']): x['id'] for x in board['questions']}
            if _normalized(q.text) in asked:
                aliases[q.id] = asked[_normalized(q.text)]  # same question asked again: keep the original
                continue
            if len(board['questions']) >= MAX_QUESTIONS or q.id in {x['id'] for x in board['questions']}:
                continue
            linked = [h for h in q.hypotheses if h in {x['id'] for x in board['hypotheses']}]
            if linked:
                board['questions'].append({'id': q.id, 'text': q.text, 'hypotheses': linked})
                added.append(q.id)
        return added, aliases

    def _loop(self):
        self.progress('planning', 2)
        rounds = []
        board, actions = self._plan()
        self.audit.call(self.id, 'v3-board-0', 'v3_plan', 'v3_planner', {}, None, lambda: deepcopy(board))
        self.progress('investigating', 3)
        outcomes, new, gained = self._run_actions(0, actions, board)
        record = {'round': 0, 'actions': outcomes, 'new_evidence_ids': new, 'gained': gained,
                  'reason': 'Kế hoạch ban đầu', 'finished': time.time()}
        rounds.append(self.audit.call(self.id, 'v3-round-0', 'v3_round', 'v3_loop', {'round': 0}, None, lambda: record))
        conclusion, stop = None, None
        preferred = list(new)
        for round_no in range(1, self.max_rounds + 1):
            affordable = self._affordable_calls()
            if affordable < 1:
                stop = 'insufficient_time_for_next_inference'
                break
            if self.audit.counts(self.id).get('model', 0) >= self.limits.model_calls:
                stop = 'model_budget'
                break
            # Only valid exhausted reads/duplicates imply no progress. Failed actions are not coverage.
            exhausted = (bool(rounds[-1]['actions']) and not rounds[-1]['gained'] and
                         all(o['status'] in READ_OK | {'duplicate'} for o in rounds[-1]['actions']))
            final = (round_no == self.max_rounds or affordable < 2 or exhausted
                     or self.audit.counts(self.id).get('model', 0) + 1 >= self.limits.model_calls)
            system = ASSESS_SYSTEM + (FINAL_NOTE if final else '')
            packet, aliases = self._assessment_packet(board, rounds, system, preferred)
            visible = list(aliases.values())
            if final:
                packet['final_round'] = True
            used = len(board['questions'])
            new_ids = [f'Q{i}' for i in range(1, 10) if f'Q{i}' not in {q['id'] for q in board['questions']}]
            new_ids = new_ids[:max(0, min(2, MAX_QUESTIONS - used))]
            # Answered questions are settled on the board; only open ones are assessed again.
            open_ids = [q['id'] for q in board['questions']
                        if (board['status'].get(q['id']) or {}).get('status') != 'answered']
            schema = assessment_grammar(self.tool_view[0], open_ids,
                                        [h['id'] for h in board['hypotheses']], list(aliases), new_ids, final=final)
            accepted = False
            for attempt in range(2):
                call_id = f'v3-assess-{round_no}' + ('-repair' if attempt else '')
                try:
                    assessment = self._ask(call_id, 'v3_assessor', system, packet, schema, RoundAssessment)
                    assessment = resolve_refs(assessment, aliases)
                    candidate = deepcopy(board)
                    added, same_as = self._apply(candidate, assessment, visible)
                    actions = [a.model_copy(update={'question_id': same_as.get(a.question_id, a.question_id)})
                               for a in assessment.actions] if assessment.decision == 'investigate' else []
                    known = {q['id'] for q in candidate['questions']}
                    if assessment.decision == 'investigate':
                        if final or not actions:
                            raise ValueError('Investigate requires actions and is not allowed in the final round')
                        if any(a.question_id not in known for a in actions):
                            raise ValueError('Action references an undeclared question; declare it in new_questions first')
                        if any(a.tool not in self.offered for a in actions):
                            raise ValueError('Action tool is outside the offered grant')
                    elif assessment.conclusion is None:
                        raise ValueError('Conclude requires a conclusion')
                    board = candidate
                    accepted = True
                    break
                except ValueError as exc:
                    error = str(exc)[:400]
                    self.audit.call(self.id, call_id + '-validation', 'v3_validation', 'v3_assessor',
                                    {'round': round_no, 'attempt': attempt}, None,
                                    lambda: {'error': error, 'accepted': False})
                    if attempt or self.audit.counts(self.id).get('model', 0) >= self.limits.model_calls or self._affordable_calls() < 1:
                        break
                    # Original evidence remains intact; one actionable correction, never a forced conclusion.
                    if size(packet) + len(error.encode('utf-8')) + 32 > self._budget(system):
                        break  # Do not evict evidence to make room for a repair message.
                    packet['repair_error'] = error
            if not accepted:
                stop = 'invalid_assessment'
                self.audit.update(self.id, {'error': 'ValueError: ' + error})
                rounds.append(self.audit.call(self.id, f'v3-round-{round_no}', 'v3_round', 'v3_loop', {'round': round_no},
                    None, lambda: {'round': round_no, 'error': 'invalid_assessment', 'detail': error,
                                   'actions': [], 'gained': False, 'board': deepcopy(board), 'finished': time.time()}))
                break
            if assessment.decision == 'conclude':
                conclusion = assessment.conclusion
            outcomes, new, gained = self._run_actions(round_no, actions, board, rounds)
            snapshot = {'round': round_no, 'decision': assessment.decision, 'assessment': assessment.model_dump(),
                        'visible_evidence_ids': visible, 'evidence_aliases': aliases, 'added_questions': added, 'actions': outcomes,
                        'new_evidence_ids': new, 'gained': gained, 'final': final, 'finished': time.time(),
                        'board': deepcopy(board)}
            rounds.append(self.audit.call(self.id, f'v3-round-{round_no}', 'v3_round', 'v3_loop', {'round': round_no},
                                          None, lambda: snapshot))
            if conclusion is not None:
                stop = 'ai_concluded'
                break
            # Prefer what this round found, then what the AI cited.
            cited = [r for item in assessment.questions.values() for r in item.evidence_ids]
            preferred = list(dict.fromkeys(new + cited))
        return board, rounds, conclusion, stop or 'round_limit'

    # Report ---------------------------------------------------------------

    def _report(self, board, conclusion, stop):
        status, hyp_status = board['status'], board['hypothesis_status']
        findings, unknowns = [], []
        for q in board['questions']:
            item = status.get(q['id'])
            if item and item['status'] == 'answered':
                same = next((f for f in findings if _normalized(f['statement']) == _normalized(item['answer'])), None)
                if same:
                    same['evidence_ids'] = list(dict.fromkeys(same['evidence_ids'] + item['evidence_ids']))
                else:
                    findings.append({'statement': item['answer'], 'evidence_ids': list(item['evidence_ids'])})
            elif item and item['status'] == 'unanswerable':
                unknowns.append(f"{q['text']} – {item['answer']}"[:600])
            else:
                unknowns.append(q['text'])
        hypotheses = []
        for h in board['hypotheses']:
            item = hyp_status.get(h['id'])
            refs = item['evidence_ids'] if item else []
            state = item['status'] if item else 'open'
            hypotheses.append({'id': h['id'], 'statement': item['rationale'] if item else h['statement'],
                               'status': state, 'evidence_ids': refs,
                               'supporting': refs if state == 'supported' else [],
                               'refuting': refs if state == 'refuted' else [],
                               'question': '' if state != 'open' else next(
                                   (q['text'] for q in board['questions'] if h['id'] in q['hypotheses']
                                    and status.get(q['id'], {}).get('status') != 'answered'), '')})
        if conclusion is not None:
            report = {'incident_type': conclusion.incident_type, 'verdict': conclusion.verdict,
                      'reasoning': conclusion.summary, 'recommendations': conclusion.recommendations}
        else:
            answered = '; '.join(f['statement'] for f in findings)[:1500]
            report = {'incident_type': str((self.alert.get('rule') or {}).get('description') or 'Cảnh báo bảo mật')[:200],
                      'verdict': 'inconclusive',
                      'reasoning': ('AI chưa đưa ra kết luận cuối cùng trước khi dừng. ' +
                                    (f'Đã xác định: {answered}' if answered else 'Chưa có câu hỏi nào được trả lời.')),
                      'recommendations': ['Chuyên viên SOC xem xét các câu hỏi còn mở và bằng chứng đã thu thập.']}
        report.update(findings=findings, hypotheses=hypotheses, unknowns=unknowns[:20], confidence=None)
        return InvestigationReport.model_validate(report).model_dump()

    def _finish(self, board, rounds, conclusion, stop):
        self.progress('concluding', 4)
        report = self._report(board, conclusion, stop) if board else self._fallback(stop)
        observations = [{'tool': o['tool'], 'status': o['status'], 'error': o.get('error'),
                         'count': o.get('returned_count')} for r in rounds for o in r.get('actions', [])]
        # The shared verifier keeps known hypothesis IDs only when they are passed as prior state.
        state = {'report': report, 'hypotheses': deepcopy(report['hypotheses']), 'stop_reason': stop,
                 'unresolved': conclusion is None,
                 'observations': observations, 'review_checks': [], 'context_truncated': False}
        report = self._verify(state)['report']
        conflict = board and conclusion and verdict_conflict(conclusion.verdict, board['hypotheses'],
                                                             board['hypothesis_status'])
        if conflict:
            # The AI's own board does not support its verdict: keep model_verdict, hold the decision.
            report.update(verdict='inconclusive', confidence=None, needs_analyst=True, review_status='pending')
            report['policy_adjustments'] = list(dict.fromkeys(report.get('policy_adjustments', []) + [conflict]))
            report['review_reasons'] = list(dict.fromkeys(report.get('review_reasons', []) + [conflict]))
        report['investigation_engine'] = ENGINE
        report['stop_reason'] = stop
        self.progress('saving', 6)
        metrics = self._metrics()
        metrics['rounds'] = len([r for r in rounds if r['round'] > 0])
        metrics['cache_hits'] = sum(1 for r in rounds for o in r.get('actions', []) if o.get('cache_hit'))
        report['performance'] = metrics
        self.audit.update(self.id, {'investigation_engine': ENGINE, 'performance': metrics})
        self.save({'report': report})
        return report

    def run_alert(self, alert, force_new=False):
        from wazuh_integration.mapper import is_security_alert
        if not is_security_alert(alert):
            raise WorkflowError('not_security_alert', 'Ordinary logs cannot launch an investigation')
        with self.audit.lease(alert['id'], self.default_limits.seconds):
            previous = self.audit.current(alert['id'])
            if previous and previous['status'] == 'completed' and not force_new:
                return previous['report']
            if previous and previous['status'] == 'running':
                if previous['summary'].get('investigation_engine') != ENGINE:
                    raise WorkflowError('engine_mismatch', 'An investigation is already running with another workflow')
                self.run = previous
            else:
                self.run = self.audit.create(alert['id'], self.default_limits.model_dump())
            self.id, self.alert = self.run['id'], alert
            self.limits = Limits.model_validate(self.run['summary']['limits'])
            self.audit.update(self.id, {'investigation_engine': ENGINE})
            try:
                agent = str((alert.get('agent') or {}).get('id') or '')
                # Explicit backend read-only grant; every granted tool is offered to the AI.
                self.inputs = InvestigationInputs(self.store, self.audit, incident_id=self.id, agent_id=agent,
                                                   allowed_tools=(set(MODELS) - {'search_runbook'}) | {'search_knowledge'},
                                                   knowledge_corpora=('mitre','cve'))
                self.tools = self.inputs.task_tools()
                if self.retrieve is not None:
                    self.tools.retrieve = self.retrieve
                stop = self._initialize()
                board, rounds, conclusion = None, [], None
                if stop is None:
                    self.tool_view = self._catalog()
                    self.offered = self.tool_view[0]
                    try:
                        board, rounds, conclusion, stop = self._loop()
                    except WorkflowError as exc:
                        stop = exc.code
                        board, rounds = self._recorded_state()
                    except (ValidationError, ValueError) as exc:
                        board, rounds = self._recorded_state()
                        stop = 'invalid_assessment' if board else 'invalid_plan'
                        self.audit.update(self.id, {'error': f'{type(exc).__name__}: {exc}'[:1000]})
                return self._finish(board, rounds, conclusion, stop)
            except Exception as exc:
                counts = self.audit.counts(self.id)
                self.audit.update(self.id, {'node': 'failed', 'stop_reason': getattr(exc, 'code', 'workflow_error'),
                    'error': str(exc)[:1000], 'finished_at': time.time(), 'model_calls': counts.get('model', 0),
                    'tool_calls': counts.get('tool', 0), 'needs_analyst': True, 'review_status': 'pending',
                    'review_reasons': ['Investigation failed; inspect the recorded error and available evidence.']}, 'failed')
                raise

    def _recorded_state(self):
        """Board and rounds already journaled, for a report after an early stop."""
        with self.audit.connect() as db:
            rows = db.execute("""SELECT kind,result FROM calls WHERE incident_id=? AND kind IN ('v3_plan','v3_round')
                AND state='completed' ORDER BY started,id""", (self.id,)).fetchall()
        board, rounds = None, []
        for row in rows:
            value = json.loads(row['result'])
            if row['kind'] == 'v3_plan':
                board = value
            else:
                rounds.append(value)
                board = value.get('board') or board
        return board, rounds
