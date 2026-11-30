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


def run(use_https: bool = False, argv: Sequence[str] | None = None) -> None:
    """Start the AI-WAF ASGI proxy server using Uvicorn."""
    args = parse_args(argv)
    cfg = load_config(args.config)
    scheme = args.protocol.rstrip(":/") or "http"
    cfg.upstream_url = args.hostname if "://" in args.hostname else f"{scheme}://{args.hostname}"
    cfg.listen_host = args.proxy_hostname
    cfg.listen_port = args.port
    if args.block is not None:
        cfg.block_requests = args.block

    asgi_app = create_app(cfg)
    uvicorn_kwargs: dict[str, object] = {
        "host": cfg.listen_host,
        "port": cfg.listen_port,
    }
    certfile = args.certfile or (Path("cert.pem") if use_https else cfg.tls_certfile)
    keyfile = args.keyfile or (Path("key.pem") if use_https else cfg.tls_keyfile)
    if (use_https or (args.certfile and args.keyfile)) and certfile and keyfile:
        uvicorn_kwargs["ssl_certfile"] = str(certfile)
        uvicorn_kwargs["ssl_keyfile"] = str(keyfile)

    uvicorn.run(asgi_app, **uvicorn_kwargs)


if __name__ == "__main__":
    run()
