"""Structured-output primitives shared by the V3 loop and the tool executor."""
import unicodedata
from typing import Annotated

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field


class StructuredOutput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


def clip_explanation(value, limit):
    """Last-resort shortening of an over-long explanation.

    Used only for free-text explanations (why a tool was chosen, why a
    hypothesis has its status), so verbose prose never discards an otherwise
    valid decision. Decision fields (tools, arguments, IDs, statuses) and
    factual statements stay strictly validated; the unclipped model reply
    remains in the audited model call.
    """
    if not isinstance(value, str):
        return value
    text = value.strip()
    if len(text) <= limit:
        return text
    cut = text[:limit - 1]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:") + "…"


def Explanation(limit):
    return Annotated[str, BeforeValidator(lambda value: clip_explanation(value, limit)),
                     Field(min_length=1, max_length=limit)]


Label = Annotated[str, Field(min_length=1, max_length=16)]
Reference = Annotated[str, Field(min_length=1, max_length=128)]
HypothesisRefs = Annotated[list[Label], Field(min_length=1, max_length=4)]


def schema_issues(error):
    return [{"code": item["type"], "path": list(item["loc"]), "message": item["msg"]}
            for item in error.errors(include_url=False, include_context=False, include_input=False)]


def _normalized(value):
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split()).rstrip(" .?!")
