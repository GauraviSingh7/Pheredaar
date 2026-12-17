"""Graph nodes.

Each node takes state and returns new state; none mutates what it was given,
because a LangGraph node can be replayed after an ``interrupt()`` and a node
that edits shared state compounds its own effects when it runs twice.
"""
