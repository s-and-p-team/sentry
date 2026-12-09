"""Label lineage's pure nouns, moved from dg's ``data_governance/label_lineage``: what is
needed to carry labels between hops into OPA's input (:mod:`sentry.data_rules.labels`).

- :mod:`.value` reads a finding's value;
- :mod:`.units` holds the nouns (:class:`~.units.Site`, :class:`~.units.Unit`,
  :class:`~.units.Occurrence`) and the units of one payload;
- :mod:`.summary` says what a leg inherited and what one trace derived, and ranks
  sensitivity levels (:func:`~.summary.highest`).

The derivation itself (dg's matcher registry ``find``, the trace walk ``fold`` and the
cross-conversation rules ``cross``) and its database side stay in dg: they read dg's
data lineage and configuration.
"""
