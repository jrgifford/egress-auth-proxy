"""``eap`` entrypoint: launch mitmdump with the injection addon."""

from __future__ import annotations

import os
import sys

from .config import Config


def main(argv: list[str] | None = None) -> None:
    # Validate config early so a missing API key fails fast with a clear error
    # rather than surfacing from deep inside mitmproxy.
    config = Config.from_env()
    entry = os.path.join(os.path.dirname(__file__), "mitm_entry.py")
    args = [
        "mitmdump",
        "-s",
        entry,
        "--listen-host",
        config.data_host,
        "--listen-port",
        str(config.data_port),
        "--set",
        f"confdir={config.confdir}",
        # Quiet the per-flow log lines; this is infrastructure, not a debug tap.
        "--set",
        "flow_detail=0",
        *(argv if argv is not None else sys.argv[1:]),
    ]
    os.execvp("mitmdump", args)
