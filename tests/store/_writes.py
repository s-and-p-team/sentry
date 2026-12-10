"""Writes, entries and flows the store tests share (dg's ``test_written_rules_api.py``
and ``test_destination_routes.py`` helpers)."""

from __future__ import annotations

from typing import Any


def rule(rule_id="R1", text="Email addresses must never be posted to GitHub.", **fields) -> dict[str, Any]:
    out = {
        "rule_id": rule_id,
        "source_text": text,
        "data_items": [{"list_of_entities": ["EMAIL"]}],
        "data_destinations": [{"data_destination_types": ["github"]}],
        "rule_decision": {"enforcement_type": "block", "explanation": text, "confidence": 1.0},
    }
    out.update(fields)
    return out


def write(*rules, scope=None, unclear=(), version="v1") -> dict[str, Any]:
    return {
        "policy": {"name": "Security policy", "version": version},
        "scope": scope or {"kind": "organisation"},
        "writer": "sentry",
        "rules": list(rules),
        "unclear": list(unclear),
    }


def agent_scope(name: str) -> dict[str, Any]:
    return {"kind": "agent", "processing_agents": [name]}


def entry(pattern="tool.example", types=("external_api",), category="external", trust="UNTRUSTED_EXTERNAL"):
    return {
        "host_pattern": pattern,
        "data_destination_types": list(types),
        "data_destination_category": category,
        "data_destination_trust_level": trust,
    }


def flow(entity="EMAIL", types=("github",), category="external", trust="UNTRUSTED_EXTERNAL", agent=None):
    out: dict[str, Any] = {
        "event_type": "external_sharing",
        "data_items": [
            {
                "list_of_entities": [entity],
                "regulatory_tags": ["PII"],
                "classification_level": "CONFIDENTIAL",
                "entities": [],
            }
        ],
        "data_destinations": [
            {
                "data_destination_name": "h",
                "data_destination_types": list(types),
                "data_destination_categories": [category],
                "data_destination_trust_level": trust,
                "data_destination_trust_level_category": "UNTRUSTED",
            }
        ],
        "requested_actions": ["send"],
    }
    if agent:
        out["processing_agents"] = [{"agent_name": agent}]
    return {"flows": {"request": out}}
