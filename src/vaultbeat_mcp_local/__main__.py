"""Allow `python -m vaultbeat_mcp_local ...` as a signed-interpreter entry point."""

from __future__ import annotations

from vaultbeat_mcp_local.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
