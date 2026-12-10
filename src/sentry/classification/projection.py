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
- the message-list envelope, a dict whose ``messages`` is a list with at least one
  dict message carrying a non-empty ``message.content`` string, projects to those message bodies
  joined by newlines: the prose first, so a finding in a body has the same offsets
  whatever else the payload holds. Then, on a line of its own, comes everything else
  of the payload, serialised canonically: the payload with the projected bodies
  removed (every other key of each message, a message that is not a dict, and every
  key beside ``messages``). So the whole payload is classified and nothing can hide
  beside the message bodies; a remainder with nothing left (only the bodies) adds
  nothing. An envelope whose messages carry no text is serialised whole instead (an
  empty projection would classify nothing and hide the content);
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
    envelope = _envelope(content)
    if envelope is None:
        return _serialize_whole(content)
    bodies, remainder = envelope
    if remainder is None:
        return "\n".join(bodies)
    return "\n".join([*bodies, _serialize_whole(remainder)])


def is_projectable(content: Any) -> bool:
    """Whether *content* has a dedicated prose projection (a bare string or the
    message-list envelope) rather than taking the whole-JSONB fallback. The
    single source of truth for the projection-coverage signal: the driver counts
    a ``projection_fallbacks_total`` exactly when this is ``False``, so the
    metric can never drift from the rule — add a shape and both the projection
    and its coverage counter move together."""
    return isinstance(content, str) or _envelope(content) is not None


def _envelope(content: Any) -> tuple[list[str], dict[str, Any] | None] | None:
    """The message-list envelope's parts: its textual ``message.content`` bodies, in
    message order, and the payload without them (``None`` when nothing else is left).
    ``None`` when *content* is not that envelope: not a dict, ``messages`` missing or
    not a list, or none of its messages carries text (e.g. a pure tool-call turn)."""
    if not isinstance(content, dict) or not isinstance(content.get("messages"), list):
        return None
    bodies: list[str] = []
    rest: list[Any] = []
    for message in content["messages"]:
        body = message.get(_MESSAGE_CONTENT_KEY) if isinstance(message, dict) else None
        if isinstance(body, str) and body:
            bodies.append(body)
            rest.append({key: value for key, value in message.items() if key != _MESSAGE_CONTENT_KEY})
        else:
            rest.append(message)
    if not bodies:
        return None
    siblings = {key: value for key, value in content.items() if key != "messages"}
    if not siblings and all(message == {} for message in rest):
        return bodies, None
    return bodies, {**siblings, "messages": rest}


def _serialize_whole(content: Any) -> str:
    """The fallback: serialize the whole ``content`` to a canonical string
    (sorted keys, non-ASCII preserved) — deterministic so re-runs and dedup match.
    Best-effort; also the projection-coverage-gap signal."""
    return json.dumps(content, sort_keys=True, ensure_ascii=False, default=str)
