"""Compatibility wrapper delegating rule downloads to atomic_download_rule."""

from __future__ import annotations

from pathlib import Path

from ai_waf.runtime.updater import DEFAULT_RULE_SOURCES, atomic_download_rule


def download_file(save_dir: str, url: str) -> bool:
    """Download a rule file from url into save_dir atomically."""
    filename = url.rstrip("/").split("/")[-1] or "rule.txt"
    dest_path = Path(save_dir) / filename
    return atomic_download_rule(url, dest_path)


if __name__ == "__main__":
    for rel_path, rule_url in DEFAULT_RULE_SOURCES.items():
        target_dir = str(Path("rules") / rel_path.parent)
        ok = download_file(target_dir, rule_url)
        status = "Downloaded" if ok else "Failed"
        print(f"{status}: {rule_url} -> {target_dir}")
