#!/usr/bin/env python3
"""Legacy CLI wrapper delegating to the modular FastAPI/Uvicorn AI-WAF service."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

import uvicorn

from ai_waf.runtime.config import load_config
from ai_waf.runtime.proxy_app import create_app


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse legacy proxy flags alongside --block / --no-block."""
    parser = argparse.ArgumentParser(description="AI-WAF ASGI reverse proxy")
    parser.add_argument(
        "--protocol",
        dest="protocol",
        type=str,
        default="http://",
        help='Upstream protocol prefix ("http://" or "https://")',
    )
    parser.add_argument(
        "--port",
        dest="port",
        type=int,
        default=9999,
        help="Listen port for the proxy (default: 9999)",
    )
    parser.add_argument(
        "--proxy_hostname",
        dest="proxy_hostname",
        type=str,
        default="0.0.0.0",
        help="Host interface to bind (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--hostname",
        dest="hostname",
        type=str,
        default="127.0.0.1:8000",
        help="Upstream host[:port] or full URL (default: 127.0.0.1:8000)",
    )
    parser.add_argument(
        "--config",
        dest="config",
        type=Path,
        default=None,
        help="Optional path to waf.yaml",
    )
    parser.add_argument(
        "--block",
        dest="block",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable active 403 blocking (--no-block for detect-only)",
    )
    parser.add_argument(
        "--certfile",
        dest="certfile",
        type=Path,
        default=None,
        help="Optional TLS certificate PEM path",
    )
    parser.add_argument(
        "--keyfile",
        dest="keyfile",
        type=Path,
        default=None,
        help="Optional TLS private key PEM path",
    )
    return parser.parse_args(list(argv) if argv is not None else sys.argv[1:])


def run(
    USE_HTTPS: bool = False,
    argv: Sequence[str] | None = None,
    *,
    use_https: bool | None = None,
) -> None:
    """Start the AI-WAF ASGI proxy server using Uvicorn."""
    args = parse_args(argv)
    if (args.certfile is None) != (args.keyfile is None):
        raise ValueError("Both --certfile and --keyfile must be provided together.")

    cfg = load_config(args.config)
    scheme = args.protocol.rstrip(":/") or "http"
    cfg.upstream_url = args.hostname if "://" in args.hostname else f"{scheme}://{args.hostname}"
    cfg.listen_host = args.proxy_hostname
    cfg.listen_port = args.port
    if args.block is not None:
        cfg.block_requests = args.block

    certfile = args.certfile if args.certfile is not None else cfg.tls_certfile
    keyfile = args.keyfile if args.keyfile is not None else cfg.tls_keyfile
    if (certfile is None) != (keyfile is None):
        raise ValueError("Both TLS certfile and keyfile must be provided together.")

    https_requested = bool(USE_HTTPS or use_https)
    if https_requested and (certfile is None or keyfile is None):
        raise ValueError(
            "USE_HTTPS=True requires both TLS certfile and keyfile via CLI or config."
        )

    asgi_app = create_app(cfg)
    uvicorn_kwargs: dict[str, object] = {
        "host": cfg.listen_host,
        "port": cfg.listen_port,
    }
    if certfile is not None and keyfile is not None:
        uvicorn_kwargs["ssl_certfile"] = str(certfile)
        uvicorn_kwargs["ssl_keyfile"] = str(keyfile)

    uvicorn.run(asgi_app, **uvicorn_kwargs)


if __name__ == "__main__":
    run()
