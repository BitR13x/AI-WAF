"""Atomic rule and threat-feed downloader."""

from __future__ import annotations

from collections.abc import Mapping
import logging
import os
from pathlib import Path
import tempfile

import httpx

logger = logging.getLogger(__name__)

DEFAULT_RULE_SOURCES: dict[Path, str] = {
    Path("blacklist/compromised-ips.txt"): (
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
    ),
}


def atomic_download_rule(
    url: str,
    dest_path: Path,
    timeout: float = 15.0,
    client: httpx.Client | None = None,
) -> bool:
    """Download a rule file over HTTP and atomically replace dest_path on HTTP 200."""
    owns_client = client is None
    active_client = (
        client if client is not None else httpx.Client(timeout=timeout, follow_redirects=True)
    )
    try:
        response = active_client.get(url, timeout=timeout)
        if response.status_code != 200:
            logger.warning("Failed to download %s: HTTP %s", url, response.status_code)
            return False

        content = response.content
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        if dest_path.is_file() and dest_path.read_bytes() == content:
            return True

        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{dest_path.name}.",
            suffix=".tmp",
            dir=str(dest_path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, dest_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        return True
    except httpx.HTTPError as exc:
        logger.warning("HTTP error downloading %s: %s", url, exc, exc_info=True)
        return False
    finally:
        if owns_client:
            active_client.close()


def sync_rules(
    rules_dir: Path,
    sources: Mapping[Path, str] | None = None,
    timeout: float = 15.0,
    client: httpx.Client | None = None,
) -> dict[Path, bool]:
    """Synchronize all configured rule feeds under rules_dir."""
    source_map = sources if sources is not None else DEFAULT_RULE_SOURCES
    owns_client = client is None
    active_client = (
        client if client is not None else httpx.Client(timeout=timeout, follow_redirects=True)
    )
    results: dict[Path, bool] = {}
    try:
        for rel_path, url in source_map.items():
            dest_path = rel_path if rel_path.is_absolute() else rules_dir / rel_path
            results[dest_path] = atomic_download_rule(
                url, dest_path, timeout=timeout, client=active_client
            )
    finally:
        if owns_client:
            active_client.close()
    return results
