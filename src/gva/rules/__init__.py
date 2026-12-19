"""Declarative detection rules: many formats in, one rule model out, run on the ingest event store.

Rules come from three places: the GVA pack bundled with the package, upstream rule repositories
fetched on the user's machine (``gva rules update``), and the user's own folders. Every format is
loaded into a :class:`gva.rules.model.RuleSpec`; nothing from a rule file is ever executed.
"""
