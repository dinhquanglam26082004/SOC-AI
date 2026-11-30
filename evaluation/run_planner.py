"""Run Phase 2 against the configured Ollama model using isolated SQLite fixtures."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from agents.investigation_inputs import InvestigationInputs, PRELIMINARY_READS
from agents.investigation_planning import InvestigationPlanning
from agents.investigation_schema import Limits
from agents.investigation_store import InvestigationStore
from common.config import OLLAMA_MODEL
from common.event_store import EventStore
from wazuh_integration.mapper import map_wazuh_alert


def event(number, *, description="Endpoint activity requires review", groups=("syslog",),
          detail="", data=None, location="journald", rule="98101", **extra):
    return {"id": str(number), "timestamp": f"2026-11-02T08:00:{number:02d}Z",
            "agent": {"id": "001", "name": "fixture-endpoint"}, "manager": {"name": "fixture-manager"},
            "rule": {"id": rule, "level": 8, "description": description, "groups": list(groups)},
            "full_log": detail, "location": location, "data": data or {}, **extra}


CASES = {
    "same_rule_login": [
        event(1, detail="sshd: Accepted publickey for deploy from 192.0.2.15", groups=("authentication_success",),
              data={"dstuser": "deploy", "srcip": "192.0.2.15"}),
        event(2, description="Authentication refused", groups=("authentication_failed",),
              detail="sshd: Failed password for deploy from 192.0.2.15", data={"dstuser": "deploy", "srcip": "192.0.2.15"}),
    ],
    "same_rule_file": [
        event(1, detail="FIM reports modification to the application logging config", location="syscheck",
              syscheck={"path": "/etc/example/logging.conf", "event": "modified"}),
        event(2, groups=("audit_command",), detail="Audit recorded a configuration management process",
              data={"audit": {"exe": "/usr/bin/ansible", "command": "ansible"}}),
    ],
    "unknown_rule": [
        event(1, rule="987654", description="Local group membership changed",
              detail="usermod: add user reports to group archive-readers",
              data={"dstuser": "reports"}, predecoder={"program_name": "usermod"}),
    ],
    "sparse_alert": [event(1, rule="987655", description="Activity threshold exceeded", location="unknown")],
    "competing_explanations": [
        event(1, rule="987656", groups=("sudo",), description="Privileged command recorded",
              detail="sudo: backup : USER=root ; COMMAND=/usr/bin/systemctl restart backup.timer",
              data={"srcuser": "backup", "dstuser": "root", "command": "/usr/bin/systemctl restart backup.timer"}),
    ],
    "multiple_sources": [
        event(1, rule="987657", groups=("authentication_success",), description="Service account login flagged",
              detail="sshd: Accepted publickey for sync from 192.0.2.24", data={"dstuser": "sync", "srcip": "192.0.2.24"}),
        event(2, groups=("audit_command",), detail="Audit observed sync script execution",
              data={"audit": {"exe": "/usr/bin/bash", "command": "sync-inventory.sh"}}),
        event(3, rule="0", location="/opt/zeek/logs/current/dns.log", groups=("zeek_telemetry",),
              data={"query": "inventory.example.test", "qtype_name": "A"}, _soc_stream="archives"),
        event(4, rule="0", location="/opt/zeek/logs/current/conn.log", groups=("zeek_telemetry",),
              data={"id": {"orig_h": "192.0.2.24", "resp_h": "198.51.100.20"},
                    "proto": "tcp", "duration": 1.4}, _soc_stream="archives"),
    ],
}


def run_case(name, path, *, client=None):
    path.mkdir(parents=True, exist_ok=True)
    events = EventStore(path / "events.sqlite")
    audit = InvestigationStore(path / "audit.sqlite")
    records = [map_wazuh_alert(row) for row in CASES[name]]
    for record in records:
        events.accept(record, False)
    alert = records[0]
    case = audit.create(alert["id"], Limits().model_dump())
    inputs = InvestigationInputs(events, audit, incident_id=case["id"], agent_id=alert["agent"]["id"],
                                 allowed_tools=PRELIMINARY_READS | {"search_knowledge"})
    planner = InvestigationPlanning(inputs) if client is None else InvestigationPlanning(inputs, client=client)
    return planner.run()


def run_benchmark(output, case_names, *, client=None):
    with TemporaryDirectory(prefix="soc-planner-") as temp:
        with output.open("w", encoding="utf-8") as stream:
            for case_name in case_names:
                result = run_case(case_name, Path(temp) / case_name, client=client)
                row = {"case": case_name, "model": OLLAMA_MODEL, **result}
                print(json.dumps(row, ensure_ascii=True), file=stream, flush=True)
                print(case_name, result["status"], result.get("error", ""), result["seconds"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, action="append")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output file")
    run_benchmark(args.output, dict.fromkeys(args.case or CASES))


if __name__ == "__main__":
    main()
