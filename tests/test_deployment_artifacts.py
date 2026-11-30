import json
import os
from pathlib import Path
import subprocess

import yaml


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_compose_ci_grafana_and_shell_scripts_are_valid():
    compose = yaml.safe_load((REPO_ROOT / "deploy/docker-compose.yml").read_text(encoding="utf-8"))
    assert {"ai-waf", "prometheus", "grafana"}.issubset(compose["services"].keys())
    ai_waf_env = compose["services"]["ai-waf"].get("environment", [])
    env_joined = "\n".join(ai_waf_env) if isinstance(ai_waf_env, list) else json.dumps(ai_waf_env)
    assert "AI_WAF_BLOCK_REQUESTS=true" in env_joined or ai_waf_env.get("AI_WAF_BLOCK_REQUESTS") in (
        True,
        "true",
    )
    assert "change-me-in-prod" in env_joined

    ci = yaml.safe_load((REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert "jobs" in ci and "test" in ci["jobs"]

    dash = json.loads(
        (REPO_ROOT / "deploy/grafana/dashboards/waf_internet_flow.json").read_text(encoding="utf-8")
    )
    raw_dash = json.dumps(dash)
    assert "waf_requests_total" in raw_dash and "waf_stage_latency_seconds" in raw_dash
    assert "waf_ai_confidence" in raw_dash

    for script in ("deploy/sync_nftables.sh", "start.sh"):
        script_path = REPO_ROOT / script
        res = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        assert os.access(script_path, os.X_OK), f"{script} must be executable"
        text = script_path.read_text(encoding="utf-8")
        assert "set -euo pipefail" in text

    start_text = (REPO_ROOT / "start.sh").read_text(encoding="utf-8")
    assert "--queue-bypass" in start_text
    assert "iptables -C" in start_text


def test_dockerfile_prometheus_and_grafana_provisioning():
    dockerfile = (REPO_ROOT / "deploy/Dockerfile").read_text(encoding="utf-8")
    assert "ai-waf" in dockerfile
    assert "9999" in dockerfile

    prom = yaml.safe_load((REPO_ROOT / "deploy/prometheus.yml").read_text(encoding="utf-8"))
    scrape_jobs = {job["job_name"]: job for job in prom["scrape_configs"]}
    assert "ai-waf" in scrape_jobs
    assert scrape_jobs["ai-waf"].get("metrics_path", "/metrics") == "/metrics"

    ds = yaml.safe_load(
        (REPO_ROOT / "deploy/grafana/provisioning/datasources/prometheus.yml").read_text(
            encoding="utf-8"
        )
    )
    assert any(item.get("type") == "prometheus" for item in ds.get("datasources", []))

    dash_prov = yaml.safe_load(
        (REPO_ROOT / "deploy/grafana/provisioning/dashboards/dashboards.yml").read_text(
            encoding="utf-8"
        )
    )
    assert dash_prov.get("providers")


def test_legacy_iptables_scripts_removed_and_readme_complete():
    assert not (REPO_ROOT / "iptables-blacklist.py").exists()
    assert not (REPO_ROOT / "iptables-whitelist.py").exists()

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for required_token in (
        "/inspect",
        "/admin/blocking",
        "X-Admin-Token",
        "proxy_pass_request_body off;",
        "AI_WAF_BLOCK_REQUESTS",
        "soup-cli",
        "Heretic",
        "sync_nftables.sh",
    ):
        assert required_token in readme


def test_sync_nftables_dry_run_is_idempotent_and_auto_merges():
    script_path = REPO_ROOT / "deploy/sync_nftables.sh"
    res = subprocess.run(
        [str(script_path), "--dry-run"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    out = res.stdout

    assert out.count("auto-merge;") == 2
    flush_idx = out.index("flush chain inet ai_waf input")
    wl_rule_idx = out.index("add rule inet ai_waf input ip saddr @whitelist_v4 accept")
    bl_rule_idx = out.index("add rule inet ai_waf input ip saddr @blacklist_v4 drop")
    assert flush_idx < wl_rule_idx < bl_rule_idx

