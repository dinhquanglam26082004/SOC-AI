"""Offline, reference-only ATT&CK context for V2 planning. No model or tool dispatch."""
from __future__ import annotations

import argparse
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from urllib.request import urlopen

VERSION = "18.0"
SOURCE = f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-{VERSION}.json"
DEFAULT_INDEX = Path(__file__).parent / "structured" / "mitre_index.json"
TECH = re.compile(r"T\d{4}(?:\.\d{3})?", re.ASCII)


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _text(value):
    return " ".join(value.split()) if isinstance(value, str) else ""


def _short(value, n):
    value = _text(value)
    if len(value) <= n:
        return value
    return value[:n-1].rsplit(" ", 1)[0] + "…" if " " in value[:n-1] else value[:n-1] + "…"


def _id(obj):
    return next((r.get("external_id", "") for r in _list(obj.get("external_references"))
                 if isinstance(r, dict) and r.get("source_name") == "mitre-attack"), "")


def _active(obj):
    return not (obj.get("revoked") or obj.get("x_mitre_deprecated"))


def build_index(bundle, *, version, sha256, source):
    """Join official STIX 2.1 relationships; reject incomplete detection datasets."""
    latest = {}
    for obj in bundle["objects"]:
        key = obj.get("id")
        if key and (key not in latest or obj.get("modified", "") >= latest[key].get("modified", "")):
            latest[key] = obj
    active = {k: v for k, v in latest.items() if _active(v)}
    strategies = defaultdict(list)
    for obj in active.values():
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "detects":
            det = active.get(obj.get("source_ref"), {})
            target = active.get(obj.get("target_ref"), {})
            if det.get("type") == "x-mitre-detection-strategy" and target.get("type") == "attack-pattern":
                strategies[target["id"]].append(det)
    techniques = {}
    analytic_count = 0
    for key, obj in sorted(active.items()):
        tid = _id(obj)
        if obj.get("type") != "attack-pattern" or not TECH.fullmatch(tid):
            continue
        detections = []
        seen = set()
        for det in sorted(strategies[key], key=_id):
            for ref in sorted(set(_list(det.get("x_mitre_analytic_refs")))):
                a = active.get(ref, {})
                aid = _id(a)
                signal = _text(a.get("description"))
                if a.get("type") != "x-mitre-analytic" or not aid or not signal or (_id(det), aid) in seen:
                    continue
                seen.add((_id(det), aid))
                logs = []
                for row in _list(a.get("x_mitre_log_source_references")):
                    dc = active.get(row.get("x_mitre_data_component_ref"), {})
                    logs.append({"component_id": _id(dc), "component": dc.get("name", ""),
                                 "name": row.get("name", ""), "channel": row.get("channel", "")})
                detections.append({"strategy": _id(det), "analytic": aid,
                                   "platforms": _list(a.get("x_mitre_platforms")),
                                   "signal": signal, "logs": logs})
        analytic_count += len(detections)
        techniques[tid] = {"name": obj.get("name", ""), "behavior": _text(obj.get("description")),
                           "platforms": _list(obj.get("x_mitre_platforms")),
                           "tactics": [p["phase_name"] for p in _list(obj.get("kill_chain_phases"))
                                       if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")],
                           "detections": detections}
    if not techniques or not analytic_count:
        raise ValueError("No active techniques with linked detection analytics; use ATT&CK v18+ STIX 2.1")
    return {"schema": 1, "version": version, "sha256": sha256, "source": source,
            "techniques": techniques}


def extract_mitre_ids(alert):
    raw = _dict(alert.get("raw_event"))
    candidates = (alert.get("mitre"), _dict(alert.get("rule")).get("mitre"),
                  _dict(raw.get("rule")).get("mitre"))
    ids = []
    for value in candidates:
        value = _dict(value).get("id")
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str):
                item = item.strip().upper()
                if TECH.fullmatch(item) and item not in ids:
                    ids.append(item)
    return ids


def endpoint_platform(alert):
    raw = _dict(alert.get("raw_event"))
    for agent in (_dict(alert.get("agent")), _dict(raw.get("agent"))):
        os_info = agent.get("os")
        val = " ".join(str(v) for v in _dict(os_info).values()) if isinstance(os_info, dict) else str(os_info or "")
        val = val.lower()
        if any(x in val for x in ("linux", "ubuntu", "debian", "centos", "red hat", "fedora", "suse", "kali")):
            return "Linux"
        if "windows" in val:
            return "Windows"
        if "macos" in val or "darwin" in val or "mac os" in val:
            return "macOS"
    if _dict(_dict(raw.get("data")).get("win")).get("system"):
        return "Windows"
    # Do not infer host OS from Zeek location or the ATT&CK mapping.
    return "unknown"


@lru_cache(maxsize=4)
def _load(path, mtime_ns, size):
    with open(path, encoding="utf-8") as f:
        index = json.load(f)
    if index.get("schema") != 1 or not isinstance(index.get("techniques"), dict):
        raise ValueError("Unsupported MITRE index")
    return index


def lookup(alert, index=None):
    ids = extract_mitre_ids(alert)
    platform = endpoint_platform(alert)
    result = {"status": "no_ids" if not ids else "ok", "platform": platform,
              "requested_ids": ids, "missing_ids": [], "techniques": []}
    if not ids:
        return result
    try:
        if index is None:
            path = Path(os.getenv("SOC_AI_MITRE_INDEX", str(DEFAULT_INDEX))).resolve()
            stat = path.stat()
            index = _load(str(path), stat.st_mtime_ns, stat.st_size)
        result.update(version=index["version"], sha256=index["sha256"], source=index.get("source", ""))
        techniques = index["techniques"]
        rule = _dict(alert.get("rule"))
        terms = set(re.findall(r"[a-z0-9_]{3,}", (_text(rule.get("description")) + " " +
                    _text(_dict(alert.get("raw_event")).get("full_log"))[:500]).lower()))
        for tid in ids:
            item = techniques.get(tid)
            match = "exact_id"
            resolved = tid
            if not item:
                result["missing_ids"].append(tid)
                resolved = tid.split(".")[0]
                item = techniques.get(resolved) if resolved != tid else None
                match = "parent_reference"
            if not item:
                continue
            analytics = item["detections"]
            if platform != "unknown":
                analytics = [a for a in analytics if not a["platforms"] or platform.lower() in
                             {p.lower() for p in a["platforms"]}]
            def score(a):
                words = set(re.findall(r"[a-z0-9_]{3,}", (a["signal"] + " " + json.dumps(a["logs"])).lower()))
                return (-len(terms & words), a["analytic"], a["strategy"])
            result["techniques"].append({"requested_id": tid, "id": resolved, "match": match,
                "name": item["name"], "behavior": item["behavior"], "tactics": item["tactics"],
                "detections": sorted(analytics, key=score)})
        if result["missing_ids"]:
            result["status"] = "partial" if result["techniques"] else "not_found"
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        result.update(status="unavailable", techniques=[], missing_ids=[])
    return result


def _size(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def pack_context(result, budget):
    """Fit complete JSON objects, never slice serialized JSON. One analytic per ID first."""
    packet = {"status": result["status"], "platform": result["platform"], "trust": "reference_only",
              "techniques": [], "omitted_ids": len(result["techniques"]), "missing_ids": result["missing_ids"][:8],
              "missing_count": len(result["missing_ids"])}
    if result.get("version"):
        packet["version"] = result["version"]
    if _size(packet) > budget:
        return None
    accepted = []
    # Keep all technique identities before expanding any analytic.
    for item in result["techniques"]:
        mini = {"requested_id": item["requested_id"], "id": item["id"], "match": item["match"],
                "name": _short(item["name"], 80), "detections": [], "omitted_analytics": len(item["detections"])}
        packet["techniques"].append(mini)
        packet["omitted_ids"] -= 1
        if _size(packet) > budget:
            packet["techniques"].pop(); packet["omitted_ids"] += 1
        else:
            accepted.append((item, mini))
    # Round robin: do not spend the entire context on the first technique.
    for depth in range(2):
        for item, mini in accepted:
            if len(item["detections"]) <= depth:
                continue
            a = item["detections"][depth]
            for limit in (240, 150, 85):
                logs = [{"component": _short((row["component_id"] + " " + row["component"]).strip(), 64),
                         "source": _short(row["name"] + ":" + row["channel"], 75)} for row in a["logs"][:2]]
                short = {"strategy": a["strategy"], "analytic": a["analytic"], "platforms": a["platforms"],
                         "signal": _short(a["signal"], limit), "logs": logs[:1] if limit == 85 else logs}
                mini["detections"].append(short); mini["omitted_analytics"] -= 1
                if _size(packet) <= budget:
                    break
                mini["detections"].pop(); mini["omitted_analytics"] += 1
    for item, mini in accepted:
        if item["behavior"]:
            mini["behavior"] = _short(item["behavior"], 140)
            if _size(packet) > budget:
                del mini["behavior"]
    return packet


def audit_metadata(result):
    return {k: result[k] for k in ("status", "platform", "requested_ids", "missing_ids", "version", "sha256", "source") if k in result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stix", type=Path, help="Local official ATT&CK v18.0 JSON (offline build)")
    parser.add_argument("--output", type=Path, default=DEFAULT_INDEX)
    args = parser.parse_args()
    if args.stix:
        data = args.stix.read_bytes()
    else:
        with urlopen(SOURCE, timeout=90) as response:
            data = response.read(80 * 1024 * 1024 + 1)
    if len(data) > 80 * 1024 * 1024:
        raise ValueError("STIX bundle exceeds size limit")
    bundle = json.loads(data)
    collections = [o for o in bundle["objects"] if o.get("type") == "x-mitre-collection"]
    if not any(o.get("x_mitre_version") == VERSION and "enterprise" in o.get("name", "").lower() for o in collections):
        raise ValueError(f"Expected official Enterprise ATT&CK {VERSION} collection")
    index = build_index(bundle, version=VERSION, sha256=hashlib.sha256(data).hexdigest(), source=SOURCE)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.output.parent, delete=False) as f:
        tmp = Path(f.name)
        json.dump(index, f, ensure_ascii=False, separators=(",", ":"))
    try:
        os.replace(tmp, args.output)
    finally:
        tmp.unlink(missing_ok=True)
    print(f"ATT&CK {VERSION}: {len(index['techniques'])} techniques; {sum(len(x['detections']) for x in index['techniques'].values())} analytic links")
    print(f"Index: {args.output}\nSource SHA256: {index['sha256']}")


if __name__ == "__main__":
    main()
