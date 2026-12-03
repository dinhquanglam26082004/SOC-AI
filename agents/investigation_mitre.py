"""Reference validation and task projection over the existing STIX retrieval result."""
from copy import deepcopy


def reference_ids(context):
    refs = set()
    for technique in (context or {}).get("techniques", []):
        refs.add(technique["id"])
        for detection in technique.get("detections", []):
            refs.update((detection["strategy"], detection["analytic"]))
    return refs - {""}


def validate_references(items, context):
    allowed = reference_ids(context)
    for item in items:
        refs = item.mitre_refs if hasattr(item, "mitre_refs") else item.get("mitre_refs", [])
        if len(refs) != len(set(refs)) or set(refs) - allowed:
            raise ValueError("MITRE references must be distinct IDs from the supplied reference context")


def constrain_references(schema, context):
    refs = sorted(reference_ids(context))
    for definition in schema.get("$defs", {}).values():
        field = definition.get("properties", {}).get("mitre_refs")
        if field is not None:
            if refs:
                field["items"]["enum"] = refs
                # Optional on disk for old plans, explicit in new model output.
                # [] still means the knowledge was not used for this item.
                definition.setdefault("required", []).append("mitre_refs")
            else:
                field["maxItems"] = 0


def task_context(context, task, hypotheses):
    """Prefer explicitly selected analytics; older plans fall back to alert references."""
    selected = set(task.get("mitre_refs", []))
    selection = "task_refs"
    if not selected:
        selected = {ref for h in hypotheses for ref in h.get("mitre_refs", [])}
        selection = "hypothesis_refs" if selected else "dossier_candidates"
    result = deepcopy(context)
    techniques = []
    for technique in result.get("techniques", []):
        detections = technique.get("detections", [])
        exact = [d for d in detections if d["analytic"] in selected]
        if not exact:
            exact = [d for d in detections if d["strategy"] in selected]
        if selected and technique["id"] not in selected and not exact:
            continue
        if exact:
            technique["detections"] = exact
        techniques.append(technique)
    # Missing/obsolete references must not suppress the saved candidate context.
    if not techniques and result.get("techniques"):
        techniques = result["techniques"]
        selection = "dossier_candidates"
    result["techniques"] = techniques
    result["selection"] = selection
    return result
