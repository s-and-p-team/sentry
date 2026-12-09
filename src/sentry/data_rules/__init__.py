"""dg's data rules: the catalogue, the compiler to Rego, combining and its Python oracle,
the pure half of written rules, and the policy-text checker.

- :mod:`sentry.data_rules.catalog`: the rule catalogue, read-only (``load_rules_source``).
- :mod:`sentry.data_rules.rego`: the compiler (``compile_policy``, ``FALLBACK_RULE_ID``).
- :mod:`sentry.data_rules.compile`: the bundle OPA serves (``compile_bundle``).
- :mod:`sentry.data_rules.combining`: the Python oracle of the combining modes (``combine``).
- :mod:`sentry.data_rules.written`: rules written from a policy's text, checked and
  composed (``check_write``, ``compose``, ``compile_composed``).
- :mod:`sentry.data_rules.policy_text`: a split's output against the reviewed scenarios,
  and the caller's rule (``check_output``, ``caller_verdict``).

No module here reads the environment: a setting (a catalogue's path) is a parameter.
"""
