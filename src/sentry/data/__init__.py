"""Package data shipped with sentry.

Later slices put their data files here: dg's rule schema, the entity table and its
config, the shipped catalogue, the baseline policy ``generic_policy.md`` and the
digested-policy specification ``digested-policy.md``. Read
them with ``importlib.resources.files("sentry.data") / "<name>"`` so they resolve
from an installed wheel as well as from a checkout.
"""
