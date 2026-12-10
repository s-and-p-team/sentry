"""dg's data rules: the catalogue, the compiler to Rego, combining and its Python oracle,
the pure half of written rules, the policy-text checker, and the deciding side: the
destination catalogue, OPA's input, labels between hops, the trace roll-up and the OPA
client.

- :mod:`sentry.data_rules.catalog`: the rule catalogue, read-only (``load_rules_source``).
- :mod:`sentry.data_rules.rego`: the compiler (``compile_policy``, ``FALLBACK_RULE_ID``).
- :mod:`sentry.data_rules.compile`: the bundle OPA serves (``compile_bundle``).
- :mod:`sentry.data_rules.combining`: the Python oracle of the combining modes (``combine``).
- :mod:`sentry.data_rules.written`: rules written from a policy's text, checked and
  composed (``check_write``, ``compose``, ``compile_composed``, ``compose_policy`` and
  the in-memory ``ComposedPolicy`` with its ``sentences``).
- :mod:`sentry.data_rules.policy_text`: a split's output against the reviewed scenarios,
  and the caller's rule (``check_output``, ``caller_verdict``).
- :mod:`sentry.data_rules.destinations`: the destination catalogue, pure (``Entry``,
  ``validate_entry``, ``Catalogue``, ``Resolved``, ``default_catalogue``, ``hostname``).
- :mod:`sentry.data_rules.opa_input`: OPA's input from a call's evidence
  (``build_opa_input``, ``AnchorFacts``, ``LegEvidence``, ``PolicyDecision``,
  ``fingerprint``, ``strictest``).
- :mod:`sentry.data_rules.labels`: labels carried between hops (``Inherited``), an
  optional input of ``build_opa_input``.
- :mod:`sentry.data_rules.trace`: the trace roll-up (``aggregate_trace_risk``).
- :mod:`sentry.data_rules.opa`: the OPA client (``OpaClient``, ``create_opa_client``).

No module here reads the environment or a database: a setting (a catalogue's path, the
internal-host patterns, OPA's URL) and the destination catalogue are parameters.
"""
