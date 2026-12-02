"""Typer CLI entrypoint for serving AI-WAF, checking payloads, and syncing rules."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import uvicorn

from ai_waf.core.normalizer import build_request_context
from ai_waf.runtime.config import load_config
from ai_waf.runtime.proxy_app import build_pipeline, create_app
from ai_waf.runtime.updater import sync_rules as run_sync_rules

app = typer.Typer(
    name="ai-waf",
    help="Modular hybrid signature and AI Web Application Firewall.",
    no_args_is_help=True,
)


@app.command("serve")
def serve(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to waf.yaml."),
    host: str | None = typer.Option(None, "--host", help="Bind host address."),
    port: int | None = typer.Option(None, "--port", help="Bind port number."),
    upstream: str | None = typer.Option(None, "--upstream", help="Upstream base URL."),
    block: bool | None = typer.Option(
        None,
        "--block/--no-block",
        help="Enable or disable active 403 blocking (detect-only when --no-block).",
    ),
    rules_dir: Path | None = typer.Option(None, "--rules-dir", help="Rules directory."),
    model_dir: Path | None = typer.Option(None, "--model-dir", help="Model bundle directory."),
    enable_ai: bool | None = typer.Option(
        None, "--enable-ai/--disable-ai", help="Enable or disable AI classification stage."
    ),
    tls_certfile: Path | None = typer.Option(None, "--tls-certfile", help="TLS certificate path."),
    tls_keyfile: Path | None = typer.Option(None, "--tls-keyfile", help="TLS private key path."),
    log_level: str | None = typer.Option(None, "--log-level", help="Log level: DEBUG, INFO, WARNING, ERROR."),
    log_format: str | None = typer.Option(None, "--log-format", help="Log format: text or json."),
    log_file: Path | None = typer.Option(None, "--log-file", help="Optional rotating log file path."),
) -> None:
    """Start the FastAPI/Uvicorn AI-WAF reverse proxy and ForwardAuth service."""
    from ai_waf.runtime.logging_config import configure_logging, log_startup_banner

    cfg = load_config(config)
    if host is not None:
        cfg.listen_host = host
    if port is not None:
        cfg.listen_port = port
    if upstream is not None:
        cfg.upstream_url = upstream
    if block is not None:
        cfg.block_requests = block
    if rules_dir is not None:
        cfg.rules_dir = rules_dir
    if model_dir is not None:
        cfg.model_dir = model_dir
    if enable_ai is not None:
        cfg.enable_ai = enable_ai
    if tls_certfile is not None:
        cfg.tls_certfile = tls_certfile
    if tls_keyfile is not None:
        cfg.tls_keyfile = tls_keyfile
    if log_level is not None:
        cfg.log_level = log_level
    if log_format is not None:
        cfg.log_format = log_format
    if log_file is not None:
        cfg.log_file = log_file

    if (cfg.tls_certfile is None) != (cfg.tls_keyfile is None):
        raise typer.BadParameter("Both --tls-certfile and --tls-keyfile must be provided together.")

    configure_logging(
        level=cfg.log_level,
        fmt=cfg.log_format,
        log_file=cfg.log_file,
        max_bytes=cfg.log_max_bytes,
        backup_count=cfg.log_backup_count,
    )
    log_startup_banner(cfg)

    asgi_app = create_app(cfg)
    uvicorn_kwargs: dict[str, object] = {
        "host": cfg.listen_host,
        "port": cfg.listen_port,
    }
    if cfg.tls_certfile is not None and cfg.tls_keyfile is not None:
        uvicorn_kwargs["ssl_certfile"] = str(cfg.tls_certfile)
        uvicorn_kwargs["ssl_keyfile"] = str(cfg.tls_keyfile)
    uvicorn.run(asgi_app, **uvicorn_kwargs)


@app.command("check-payload")
def check_payload(
    target: str | None = typer.Argument(None, help="Optional request URI path/query to inspect."),
    method: str = typer.Option("GET", "--method", "-m", help="HTTP method."),
    path: str = typer.Option("/", "--path", "-p", help="Request URI path and query."),
    body: str = typer.Option("", "--body", "-b", help="Request body text."),
    user_agent: str = typer.Option("Mozilla/5.0", "--user-agent", "-A", help="User-Agent header."),
    client_ip: str = typer.Option("127.0.0.1", "--client-ip", help="Client IP address."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to waf.yaml."),
    rules_dir: Path | None = typer.Option(None, "--rules-dir", help="Rules directory."),
    block: bool | None = typer.Option(
        None, "--block/--no-block", help="Override blocking vs detect-only mode."
    ),
) -> None:
    """Evaluate a single request payload offline through the configured WAFPipeline."""
    cfg = load_config(config)
    if rules_dir is not None:
        cfg.rules_dir = rules_dir
    if block is not None:
        cfg.block_requests = block

    resolved_path = target if (target is not None and path == "/") else path
    headers = {"User-Agent": user_agent} if user_agent else {}
    ctx = build_request_context(
        method=method,
        raw_path=resolved_path,
        headers=headers,
        raw_body=body.encode("utf-8"),
        client_ip=client_ip,
    )
    pipeline = build_pipeline(cfg)
    decision, trace = pipeline.evaluate_request(ctx)

    summary = {
        "allowed": decision.allowed,
        "action": decision.action,
        "stage": decision.stage,
        "rule_id": decision.rule_id,
        "reason": decision.reason,
        "trace": [
            {
                "stage": item.stage,
                "allowed": item.allowed,
                "action": item.action,
                "rule_id": item.rule_id,
            }
            for item in trace
        ],
    }
    typer.echo(json.dumps(summary, indent=2))
    if not decision.allowed:
        raise typer.Exit(code=1)


@app.command("sync-rules")
def sync_rules(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to waf.yaml."),
    rules_dir: Path | None = typer.Option(None, "--rules-dir", help="Rules directory."),
    timeout: float = typer.Option(15.0, "--timeout", help="HTTP request timeout in seconds."),
) -> None:
    """Download latest threat feeds into the rules directory atomically."""
    cfg = load_config(config)
    target_rules_dir = rules_dir if rules_dir is not None else cfg.rules_dir
    results = run_sync_rules(target_rules_dir, timeout=timeout)
    failed = [str(dest) for dest, ok in results.items() if not ok]
    for dest, ok in results.items():
        status = "OK" if ok else "FAILED"
        typer.echo(f"{status}: {dest}")
    if failed:
        raise typer.Exit(code=1)


@app.command("fetch-datasets")
def fetch_datasets(
    data_dir: Path = typer.Option(Path("data"), "--data-dir", help="Dataset root directory."),
    ssrf_seed: Path = typer.Option(
        Path("rules/request/url/ssrf.data"),
        "--ssrf-seed",
        help="Local SSRF seed list path.",
    ),
    timeout: float = typer.Option(30.0, "--timeout", help="HTTP request timeout in seconds."),
) -> None:
    """Download public FWAF and PayloadsAllTheThings datasets and extract SSRF seeds."""
    from ai_waf.training.datasets import fetch_missing_datasets

    fetched = fetch_missing_datasets(data_dir=data_dir, ssrf_seed_path=ssrf_seed, timeout=timeout)
    if not fetched:
        typer.echo("No datasets fetched.")
        raise typer.Exit(code=1)
    for key, dest in sorted(fetched.items()):
        line_count = sum(1 for ln in dest.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
        typer.echo(f"{key}: {dest} ({line_count} lines)")


@app.command("build-dataset")
def build_dataset(
    data_dir: Path = typer.Option(Path("data"), "--data-dir", help="Dataset root directory."),
    train_per_attack: int = typer.Option(
        2200,
        "--train-per-attack",
        help="Training samples per attack class.",
    ),
    train_benign: int = typer.Option(
        3000,
        "--train-benign",
        help="Training samples for benign traffic (goodqueries).",
    ),
    test_per_class: int = typer.Option(
        150,
        "--test-per-class",
        help="Strictly held-out test samples per class.",
    ),
    seed: int = typer.Option(42, "--seed", help="Random seed."),
) -> None:
    """Download multi-source WAF corpora and build balanced multi-method train/test JSONL files."""
    from ai_waf.training.corpus_builder import build_enriched_waf_corpus

    paths = build_enriched_waf_corpus(
        data_dir=data_dir,
        train_per_attack_class=train_per_attack,
        train_benign_count=train_benign,
        test_per_class=test_per_class,
        seed=seed,
    )
    for name, path in paths.items():
        count = sum(1 for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip())
        typer.echo(f"{name}: {count} records -> {path}")


@app.command("prepare-soup-data")
def prepare_soup_data(
    data_dir: Path = typer.Option(Path("data"), "--data-dir", help="Dataset root directory."),
    output: Path = typer.Option(
        Path("data/soup_train.jsonl"),
        "--output",
        "-o",
        help="Destination Alpaca JSONL file for soup-cli.",
    ),
    max_per_class: int | None = typer.Option(
        2500,
        "--max-per-class",
        help="Maximum deduplicated samples per label class.",
    ),
    seed: int = typer.Option(42, "--seed", help="Random seed for class balancing."),
    fetch_missing: bool = typer.Option(
        True,
        "--fetch-missing/--no-fetch-missing",
        help="Fetch missing datasets before preparing JSONL.",
    ),
    soup_config: Path = typer.Option(
        Path("config/soup.yaml"),
        "--soup-config",
        help="Optional soup.yaml path to validate when present.",
    ),
) -> None:
    """Combine FWAF and attack datasets into balanced Alpaca JSONL for soup-cli."""
    from ai_waf.training.datasets import (
        export_soup_alpaca_jsonl,
        fetch_missing_datasets,
        load_attack_dir,
        load_legacy_fwaf_dir,
    )
    from ai_waf.training.soup import validate_soup_config

    if fetch_missing:
        fetch_missing_datasets(data_dir=data_dir)

    samples = load_legacy_fwaf_dir(data_dir / "fwaf-dataset") + load_attack_dir(
        data_dir / "attack-datasets"
    )
    if not samples:
        typer.echo(f"No samples found under {data_dir}")
        raise typer.Exit(code=1)

    written_path = export_soup_alpaca_jsonl(
        samples,
        output_path=output,
        max_per_class=max_per_class,
        seed=seed,
    )
    if soup_config.is_file():
        validate_soup_config(soup_config)

    exported_count = sum(1 for ln in written_path.read_text(encoding="utf-8").splitlines() if ln.strip())
    typer.echo(f"Wrote {exported_count} Alpaca records to {written_path}")


if __name__ == "__main__":
    app()
