"""canary verdicts registry.

A public, append-only log of `canary` verdicts for MCP servers. The CLI
does the scanning; this service remembers the results so that "has anyone
scanned this server before?" is answerable with a URL.
"""

__version__ = "0.1.0"
