"""The Text projection rule: a payload's JSON ``content`` to its **Classifiable text**.

The **Classifiable text** is the natural-language string classification feeds the
detector. Detected **Finding** offsets are char positions into the *projected* string,
not into the stored JSON.

The projection is a function of the content alone. In dg a payload is one row per
distinct bytes, classified once, while the **Content kind** (the role the bytes played
on one leg) belongs to the leg; a projection that dispatched on the kind would make
"classified once" depend on which leg was written first. So the rule recognises the
shapes it knows structurally:

- a bare string is the text, verbatim (a completion, an a2a artifact, a tool result,
  a tool's argument string);
- the message-list envelope ``{"messages": [{"message.content": ...}, ...]}`` (exactly
  that one key) projects to its message bodies joined by newlines: the prose, not the
  envelope. An envelope whose messages carry no text is serialised whole instead (an
  empty projection would classify nothing and hide the content), and a dict with any
  other key beside ``messages`` is not the envelope and is serialised whole, so no
  sibling field can hide behind the message bodies;
- anything else is serialised whole to a canonical string: best-effort classification
  that also marks a projection-coverage gap (:func:`is_projectable` is ``False``; dg
  counts it as ``projection_fallbacks_total``).
"""

from __future__ import annotations

import json
from typing import Any

# The message-body sub-key inside an LLM message dict. P-interactions splits
# ``llm.input_messages.N.message.content`` into a per-message dict keyed by the
# post-index remainder (``message.content``, ``message.role``, …), so the prose
# lives under this key.
_MESSAGE_CONTENT_KEY = "message.content"


def project(content: Any) -> str:
    """Project one **Payload**'s ``content`` into its **Classifiable text**.

    A function of the content alone (see the module docstring): the same bytes
    always project to the same text, whichever leg they are classified for.
    """
    if isinstance(content, str):
        return content
    bodies = _message_bodies(content)
    if bodies:
        return "\n".join(bodies)
    return _serialize_whole(content)


def is_projectable(content: Any) -> bool:
    """Whether *content* has a dedicated prose projection (a bare string or the
    message-list envelope) rather than taking the whole-JSONB fallback. The
    single source of truth for the projection-coverage signal: the driver counts
    a ``projection_fallbacks_total`` exactly when this is ``False``, so the
    metric can never drift from the rule — add a shape and both the projection
    and its coverage counter move together."""
    return isinstance(content, str) or bool(_message_bodies(content))


def _message_bodies(content: Any) -> list[str]:
    """The textual ``message.content`` bodies of the LLM message-list envelope
    ``{"messages": [...]}``; empty when *content* is not that envelope or none
    of its messages carries text (e.g. a pure tool-call turn)."""
    if not isinstance(content, dict) or set(content) != {"messages"}:
        return []
    if not isinstance(content["messages"], list):
        return []
    bodies: list[str] = []
    for message in content["messages"]:
        if not isinstance(message, dict):
            continue
        body = message.get(_MESSAGE_CONTENT_KEY)
        if isinstance(body, str) and body:
            bodies.append(body)
    return bodies


def _serialize_whole(content: Any) -> str:
    """The fallback: serialize the whole ``content`` to a canonical string
    (sorted keys, non-ASCII preserved) — deterministic so re-runs and dedup match.
    Best-effort; also the projection-coverage-gap signal."""
    return json.dumps(content, sort_keys=True, ensure_ascii=False, default=str)
