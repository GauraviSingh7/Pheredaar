"""Language-model plumbing: the injected client, a response cache, a ledger.

Nothing in this package decides whether something is a vulnerability. See
``shipcheck.routing`` for the deterministic part, which deliberately cannot
import anything from here.
"""
