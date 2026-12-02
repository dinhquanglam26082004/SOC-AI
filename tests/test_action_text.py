"""Over-long explanations are clipped; decision fields stay strictly validated."""
import pytest
from pydantic import ValidationError

from agents.investigation_executor import ACTION_TEXT_LIMIT, TaskDecision
from agents.investigation_plan_schema import clip_explanation


def action(**overrides):
    value = {"id": "A1", "task_id": "T1", "tool": "search_auth_events", "arguments": {"username": "victim"},
             "question": "Có bao nhiêu lần thất bại?", "rationale": "Đếm lần xác thực thất bại.",
             "hypothesis_ids": ["H1"], "depends_on": []}
    value.update(overrides)
    return value


def test_long_explanations_are_clipped_without_losing_the_decision():
    long_text = "Công cụ này giúp xác định số lần xác thực thất bại " * 30
    decision = TaskDecision.model_validate({"actions": [action(rationale=long_text)], "reason": long_text})
    assert decision.actions[0].tool == "search_auth_events"
    assert decision.actions[0].arguments == {"username": "victim"}
    for text in (decision.reason, decision.actions[0].rationale):
        assert len(text) <= ACTION_TEXT_LIMIT and text.endswith("…")
        assert long_text.startswith(text[:-1])  # cut at a word boundary, never rewritten


def test_text_within_limit_is_unchanged():
    assert clip_explanation("  Lý do ngắn.  ", ACTION_TEXT_LIMIT) == "Lý do ngắn."
    exact = "x" * ACTION_TEXT_LIMIT
    assert clip_explanation(exact, ACTION_TEXT_LIMIT) == exact


@pytest.mark.parametrize("bad", [
    {"tool": "t" * 200},                  # decision fields are not clipped
    {"hypothesis_ids": []},
    {"question": ""},                     # an empty explanation is still invalid
])
def test_decision_fields_remain_strict(bad):
    with pytest.raises(ValidationError):
        TaskDecision.model_validate({"actions": [action(**bad)], "reason": "Lý do."})


def test_assessment_explanations_clip_but_statements_do_not():
    from agents.investigation_findings import ASSESSMENT_TEXT_LIMIT, TaskAssessment
    long_text = "Các sự kiện xác thực thất bại liên tiếp từ cùng một nguồn " * 10
    base = {"task_id": "T1", "findings": [], "open_questions": [],
            "hypotheses": [{"hypothesis_id": "H1", "status": "open", "supporting": [], "refuting": [],
                            "rationale": long_text}]}
    assessment = TaskAssessment.model_validate(base)
    assert len(assessment.hypotheses[0].rationale) <= ASSESSMENT_TEXT_LIMIT
    assert assessment.hypotheses[0].status == "open"
    finding = {"statement": long_text, "hypothesis_ids": ["H1"], "evidence_ids": ["EV-1"]}
    with pytest.raises(ValidationError):  # a factual statement is never cut mid-sentence
        TaskAssessment.model_validate({**base, "findings": [finding]})
