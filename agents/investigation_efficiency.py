"""Phase 10.3: deterministic planning and scheduling checks; no additional LLM."""
import math
import unicodedata


def normalized(text):
    return ' '.join(unicodedata.normalize('NFKC', text).casefold().split()).rstrip(' .?!')


def check_distinct_tasks(plan, triage):
    """Reject duplicate explicit requirements, not speculative semantic matches.

    Multiple hypotheses can legitimately be tested with the same source. Never
    reject merely because the same tool/source might serve different tasks.
    """
    tasks = plan.tasks
    if not 1 <= len(tasks) <= 2 or any(t.dependencies for t in tasks):
        raise ValueError('Use one or two independent tasks')
    if len({t.gap for t in tasks}) != len(tasks):
        raise ValueError('One task per distinct knowledge gap; merge overlapping tasks')
    if {t.gap for t in tasks} != {g.id for g in triage.gaps}:
        raise ValueError('Every knowledge gap must have a task, including unavailable-source gaps')
    if len(tasks) == 2:
        a, b = tasks
        if normalized(a.question) == normalized(b.question):
            raise ValueError('Tasks ask the same question; merge them')
        if (set(a.candidate_sources) == set(b.candidate_sources) and
                {normalized(s) for s in a.required_evidence} == {normalized(s) for s in b.required_evidence}):
            raise ValueError('Tasks require the same evidence from the same sources; merge them')


def inference_threshold(samples):
    """Conservative estimate for a full next inference, plus audit overhead.

    No fixed 60s ceiling: on a 4GB GPU inference can take much longer.
    This is an admission heuristic, not a promise of model runtime.
    """
    values = [float(v) for v in samples if math.isfinite(float(v)) and float(v) > 0]
    return max(15., max(values, default=12.) * 1.10 + 3.)

