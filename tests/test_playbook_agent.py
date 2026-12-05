"""AI playbook selection: catalog from playbook headers, model choice, no rule mapping.
Mocked model only; playbook files are temporary except the repository catalog check."""
import json

import pytest

from agents import playbook_agent


def write(folder, name, playbook_id, *, kind="response", scope="Áp dụng khi có sự cố mẫu.",
          platform="Linux", response=True, inline_name=False):
    title = f"Playbook {playbook_id}"
    lines = [f"PLAYBOOK ID: {playbook_id}", ""]
    lines += [f"NAME: {title}"] if inline_name else ["NAME:", title]
    lines += ["", f"TYPE: {kind}"]
    if scope:
        lines += [f"SCOPE: {scope}", "NOT FOR: Trường hợp khác.", f"PLATFORM: {platform}",
                  "DATA SOURCES: Wazuh", "ATT&CK: T1110.001"]
    lines += ["", "TRIGGER:", "Mô tả.", ""]
    if response:
        lines += ["RESPONSE:", "1. Bảo toàn bằng chứng.", "2. Chặn nguồn khi được duyệt.", ""]
    lines += ["ESCALATION:", "Chuyển trưởng SOC."]
    text = "\n".join(lines)
    (folder / name).write_text(text, encoding="utf-8")
    return text


@pytest.fixture
def library(tmp_path, monkeypatch):
    monkeypatch.setattr(playbook_agent, "PLAYBOOK_ROOT", tmp_path)
    texts = {
        "PB-SSH": write(tmp_path, "ssh.txt", "PB-SSH", scope="Dò mật khẩu SSH trên Linux."),
        "PB-RDP": write(tmp_path, "rdp.txt", "PB-RDP", scope="Dò mật khẩu RDP trên Windows.", platform="Windows",
                        inline_name=True),
    }
    write(tmp_path, "ref.txt", "PB-REF", kind="reference")
    write(tmp_path, "noheader.txt", "PB-OLD", scope="")
    write(tmp_path, "noresponse.txt", "PB-NORESP", response=False)
    return texts


def model(*answers):
    calls = []

    def client(messages, **kwargs):
        calls.append(json.loads(messages[1]["content"]))
        answer = answers[min(len(calls) - 1, len(answers) - 1)]
        return {"message": {"content": json.dumps(answer)}, "done_reason": "stop"}
    client.calls = calls
    return client


REPORT = {"_alert_id": "a1", "verdict": "malicious", "incident_type": "SSH brute force",
          "findings": [{"statement": "286 lần Failed password", "evidence_ids": ["EV-1"]}]}
ALERT = {"rule": {"id": "5551", "description": "PAM: Multiple failed logins", "groups": ["pam"]},
         "agent": {"name": "ubuntu"}, "raw_event": {"location": "journald", "decoder": {"name": "pam"}}}


def test_catalog_lists_only_response_playbooks_with_a_header(library):
    cards = playbook_agent.playbook_catalog()
    assert [c["id"] for c in cards] == ["PB-RDP", "PB-SSH"]
    rdp = cards[0]
    assert rdp["name"] == "Playbook PB-RDP" and rdp["platform"] == "Windows"
    assert rdp["not_for"] == "Trường hợp khác." and rdp["attack"] == "T1110.001"


def test_model_choice_is_returned_verbatim_without_code_override(library):
    # The alert is SSH-related; code must not replace the model's choice with a mapped playbook.
    client = model({"playbook_id": "PB-RDP", "reason": "Lý do kiểm thử."})
    result = playbook_agent.select_playbook(REPORT, ALERT, client=client)
    assert result["status"] == "matched" and result["playbook_id"] == "PB-RDP"
    assert result["playbook_text"] == library["PB-RDP"] and result["playbook_source"] == "rdp.txt"
    assert result["selection"]["method"] == "ai" and result["selection"]["reason"] == "Lý do kiểm thử."
    assert result["actions"] == []
    sent = client.calls[0]
    # The model sees header cards and incident facts, not playbook bodies.
    assert {c["id"] for c in sent["playbooks"]} == {"PB-SSH", "PB-RDP"}
    assert "RESPONSE" not in json.dumps(sent["playbooks"])
    assert sent["incident"]["alert"]["decoder"] == "pam" and sent["incident"]["verdict"] == "malicious"


def test_none_means_no_playbook(library):
    client = model({"playbook_id": "NONE", "reason": "Không playbook nào khớp nền tảng."})
    result = playbook_agent.select_playbook(REPORT, ALERT, client=client)
    assert result["status"] == "not_found" and result["playbook_id"] is None
    assert result["selection"]["reason"] == "Không playbook nào khớp nền tảng."


def test_unknown_id_is_retried_once_then_refused(library):
    client = model({"playbook_id": "PB-REF", "reason": "x"}, {"playbook_id": "PB-SSH", "reason": "Khớp SSH."})
    assert playbook_agent.select_playbook(REPORT, ALERT, client=client)["playbook_id"] == "PB-SSH"
    assert len(client.calls) == 2
    bad = model({"playbook_id": "../etc/passwd", "reason": "x"})
    with pytest.raises(ValueError, match="không chọn được"):
        playbook_agent.select_playbook(REPORT, ALERT, client=bad)


@pytest.mark.parametrize("verdict", ["benign", None])
def test_no_model_call_without_a_suspicious_verdict(library, verdict):
    client = model({"playbook_id": "PB-SSH", "reason": "x"})
    result = playbook_agent.select_playbook({**REPORT, "verdict": verdict}, ALERT, client=client)
    assert result["status"] == "not_applicable" and not client.calls


def test_inconclusive_verdict_can_still_get_a_playbook(library):
    client = model({"playbook_id": "PB-SSH", "reason": "Khớp SSH."})
    assert playbook_agent.select_playbook({**REPORT, "verdict": "inconclusive"}, ALERT,
                                          client=client)["status"] == "matched"


def test_large_catalog_is_split_and_batch_winners_are_compared(library, tmp_path, monkeypatch):
    for i in range(6):
        write(tmp_path, f"extra{i}.txt", f"PB-X{i}", scope="Mô tả dài " + "phạm vi " * 60)
    monkeypatch.setenv("OLLAMA_NUM_CTX", "1600")
    monkeypatch.setenv("OLLAMA_NUM_PREDICT", "200")

    def client(messages, **kwargs):
        client.calls.append(json.loads(messages[1]["content"]))
        ids = [c["id"] for c in client.calls[-1]["playbooks"]]
        pick = "PB-SSH" if "PB-SSH" in ids else ids[0]
        return {"message": {"content": json.dumps({"playbook_id": pick, "reason": "r"})}}
    client.calls = []
    result = playbook_agent.select_playbook(REPORT, ALERT, client=client)
    final = client.calls[-1]
    assert len(client.calls) > 2 and "note" in final
    assert {c["id"] for c in final["playbooks"]} == set(result["selection"]["candidates"])
    assert result["playbook_id"] == "PB-SSH"


def test_rejects_source_outside_playbook_directory(library):
    with pytest.raises(ValueError):
        playbook_agent._read_playbook("../secret.txt")


def test_repository_playbooks_carry_the_standard_header():
    cards = playbook_agent.playbook_catalog()
    ids = {c["id"] for c in cards}
    assert len(cards) == 14 and "PB-SSH-001" in ids and "PB-EXT-DNS-TUNNELING" in ids
    # Reference notes stay in the knowledge base for investigation but cannot be chosen.
    assert not ids & {"PB-EXT-SSH", "PB-EXT-DOS", "PB-EXT-CICIDS", "PB-EXT-CICDDOS"}
    for card in cards:
        assert card["name"] and card["scope"] and card["not_for"] and card["platform"], card["id"]
        assert card["data_sources"] and card["attack"].startswith("T"), card["id"]
