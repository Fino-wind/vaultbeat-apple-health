"""Where things are in the Vaultbeat iOS app — the one place this package says so.

Every hint, error and CLI line that sends a person (or their agent) to a row in
the app reads its path from here. Rows that lived in Settings in app 1.2.8 moved to
a new MCP tab in 1.2.9 (GitHub #22), and 39 sentences across the app, this package
and the website kept pointing at the old place (GitHub #41); a path written out
in fourteen places drifts fourteen ways.

The parenthesised 1.2.8 dual-layout wording was retired on 2026-12-04 once
PostHog confirmed zero active 1.2.8 devices (last seen 2026-10-06).
`scripts/ci/check_stale_ui_paths.py` forbids the removed "Data & AI" section
name and generic "in Settings" pointers to MCP-tab controls across both the app
and all external surfaces.
"""

from __future__ import annotations

CONNECT_SERVER = "the MCP tab -> Connect an AI server"
AUTHORIZED_SERVERS = "the MCP tab -> Authorized AI Servers"
RESYNC = "the MCP tab -> 'Re-sync all health data to AI'"
# The one row that did not move to the MCP tab: it repairs HealthKit
# permissions, which every user needs with or without an AI.
HEALTH_ACCESS = "Settings -> 'Health data access'"
# Pro plans & subscription management stay in Settings (never moved to the MCP tab).
# For Free/trial accounts the top row is titled "Unlock Vaultbeat Pro"
# (for paid accounts: "Vaultbeat Pro" / "Manage Subscription").
MEMBERSHIP = "Settings -> Unlock Vaultbeat Pro"
