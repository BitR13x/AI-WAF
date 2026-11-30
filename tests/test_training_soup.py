import importlib
import json
from pathlib import Path
import sys

import httpx
import numpy as np
import pytest
from typer.testing import CliRunner

from ai_waf.cli import app
from ai_waf.inspectors.ai_classifier import ModelManifest
from ai_waf.training.datasets import (
    HERETIC_GENERATION_PROMPTS,
    PUBLIC_DATASET_URLS,
    WAFSample,
    build_label_mapping,
    export_soup_alpaca_jsonl,
    fetch_missing_datasets,
    load_attack_dir,
    load_jsonl_samples,
    load_legacy_fwaf_dir,
)
from ai_waf.training.evaluate import calibrate_threshold_for_fpr, generate_training_graphs
from ai_waf.training.export import export_waf_bundle
from ai_waf.training.soup import greedy_soup, uniform_soup, validate_soup_config
from ai_waf.training.train import select_device


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_soup_yaml_schema_and_alpaca_export_and_dataset_fetcher(tmp_path: Path):
    cfg = validate_soup_config(REPO_ROOT / "config" / "soup.yaml")
    assert "heretic" in cfg["base"].lower()
    assert cfg["task"] == "sft" and cfg["data"]["format"] == "alpaca" and cfg["quantization"] == "4bit"

    def mock_dl(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="/index.html\n/login?user=admin\n")

    dl_client = httpx.Client(transport=httpx.MockTransport(mock_dl))
    fetched = fetch_missing_datasets(
        tmp_path / "data",
        ssrf_seed_path=REPO_ROOT / "rules" / "request" / "url" / "ssrf.data",
        client=dl_client,
    )
    for key in PUBLIC_DATASET_URLS:
        assert key in fetched and fetched[key].is_file()
    assert "ssrf" in fetched and fetched["ssrf"].is_file()

    fwaf = load_legacy_fwaf_dir(fetched["fwaf_good"].parent)
    assert len(fwaf) >= 4
    alpaca_path = export_soup_alpaca_jsonl(fwaf, tmp_path / "soup_train.jsonl")
    first = json.loads(alpaca_path.read_text(encoding="utf-8").splitlines()[0])
    assert {"instruction", "input", "output"}.issubset(first.keys())
    parsed_output = json.loads(first["output"])
    assert "label" in parsed_output and "confidence" in parsed_output

    reloaded = load_jsonl_samples(alpaca_path)
    assert len(reloaded) == len(fwaf)

    label2id, id2label = build_label_mapping(fwaf)
    assert label2id["goodqueries"] == 0 and id2label[0] == "goodqueries"


def test_greedy_soup_skips_degraded_checkpoint_and_checks_keys():
    target = np.array([1.0, 2.0], dtype=np.float32)
    c_good1 = {"w": np.array([0.9, 2.1], dtype=np.float32)}
    c_good2 = {"w": np.array([1.1, 1.9], dtype=np.float32)}
    c_bad = {"w": np.array([10.0, -8.0], dtype=np.float32)}

    score_fn = lambda sd: -float(np.linalg.norm(sd["w"] - target))
    souped, kept_indices = greedy_soup([c_bad, c_good1, c_good2], score_fn)
    assert set(kept_indices) == {1, 2} and np.allclose(souped["w"], target)

    with pytest.raises(ValueError):
        uniform_soup([{"w": np.zeros(2)}, {"other": np.zeros(2)}])


def test_threshold_calibration_and_training_graphs(tmp_path: Path):
    samples = [WAFSample("/home", "benign"), WAFSample("/?q=1' OR 1=1", "sqli")] * 10
    y_true = [0, 1] * 10
    y_prob = np.array([[0.95, 0.05], [0.04, 0.96]] * 10, dtype=np.float32)
    thresh = calibrate_threshold_for_fpr(y_true, y_prob, benign_indices={0}, max_fpr=0.01)
    assert 0.5 <= thresh <= 0.99

    plots = generate_training_graphs(samples, y_true, y_prob, {0: "benign", 1: "sqli"}, tmp_path / "plots")
    assert len(plots) >= 4 and all(p.is_file() and p.stat().st_size > 0 for p in plots)


def test_validate_soup_config_rejects_unknown_keys(tmp_path: Path):
    bad_yaml = tmp_path / "bad_soup.yaml"
    bad_yaml.write_text(
        "base: heretic-org/Qwen3-4B-Instruct-2507-heretic\n"
        "task: sft\n"
        "data:\n"
        "  train: ./data/soup_train.jsonl\n"
        "  format: alpaca\n"
        "output: ./results/out\n"
        "unknown_extra_key: true\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unknown_extra_key"):
        validate_soup_config(bad_yaml)


def test_attack_dir_loader_export_bundle_device_and_cli(tmp_path: Path):
    attack_dir = tmp_path / "attack-datasets"
    attack_dir.mkdir(parents=True)
    (attack_dir / "sqli.txt").write_text("' OR 1=1--\nUNION SELECT 1\n", encoding="utf-8")
    (attack_dir / "xss.txt").write_text("<script>alert(1)</script>\n", encoding="utf-8")

    attack_samples = load_attack_dir(attack_dir)
    assert [s.label for s in attack_samples] == ["sqli", "sqli", "xss"]
    assert isinstance(HERETIC_GENERATION_PROMPTS, dict) and "sqli" in HERETIC_GENERATION_PROMPTS

    device = select_device()
    assert isinstance(device, str) and len(device) > 0

    bundle_dir = tmp_path / "bundle"
    manifest = export_waf_bundle(
        output_dir=bundle_dir,
        id2label={0: "benign", 1: "sqli"},
        model_type="soup_server",
        threshold=0.92,
        endpoint_url="http://127.0.0.1:8000/v1/chat/completions",
    )
    assert (bundle_dir / "waf_manifest.json").is_file()
    assert not (bundle_dir / "manifest.json").exists()
    assert manifest.threshold == pytest.approx(0.92)
    assert ModelManifest.from_directory(bundle_dir).threshold == pytest.approx(0.92)

    legacy_dir = tmp_path / "legacy_bundle"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "manifest.json").write_text(
        (bundle_dir / "waf_manifest.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    assert ModelManifest.from_directory(legacy_dir).threshold == pytest.approx(0.92)

    fwaf_dir = tmp_path / "fwaf-dataset"
    fwaf_dir.mkdir(parents=True)
    (fwaf_dir / "goodqueries.txt").write_text("/home\n/about\n/contact\n", encoding="utf-8")
    (fwaf_dir / "badqueries.txt").write_text("/?id=1' OR 1=1\n", encoding="utf-8")

    runner = CliRunner()
    out_jsonl = tmp_path / "prepared.jsonl"
    res = runner.invoke(
        app,
        [
            "prepare-soup-data",
            "--data-dir",
            str(tmp_path),
            "--output",
            str(out_jsonl),
            "--max-per-class",
            "2",
            "--no-fetch-missing",
        ],
    )
    assert res.exit_code == 0, res.output
    lines = out_jsonl.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 6  # 2 goodqueries, 1 badqueries, 2 sqli, 1 xss


def test_prepare_soup_data_shuffles_across_classes(tmp_path: Path):
    fwaf_dir = tmp_path / "fwaf-dataset"
    fwaf_dir.mkdir(parents=True)
    (fwaf_dir / "goodqueries.txt").write_text(
        "\n".join(f"/page/{i}" for i in range(60)) + "\n",
        encoding="utf-8",
    )
    (fwaf_dir / "badqueries.txt").write_text(
        "\n".join(f"/?bad={i}' OR 1=1" for i in range(60)) + "\n",
        encoding="utf-8",
    )
    attack_dir = tmp_path / "attack-datasets"
    attack_dir.mkdir(parents=True)
    (attack_dir / "sqli.txt").write_text(
        "\n".join(f"' UNION SELECT {i}--" for i in range(60)) + "\n",
        encoding="utf-8",
    )

    out_jsonl = tmp_path / "shuffled.jsonl"
    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "prepare-soup-data",
            "--data-dir",
            str(tmp_path),
            "--output",
            str(out_jsonl),
            "--max-per-class",
            "50",
            "--seed",
            "42",
            "--no-fetch-missing",
        ],
    )
    assert res.exit_code == 0, res.output
    reloaded = load_jsonl_samples(out_jsonl)
    assert len(reloaded) == 150
    first_50_labels = {sample.label for sample in reloaded[:50]}
    assert first_50_labels == {"goodqueries", "badqueries", "sqli"}


def test_cli_and_evaluate_import_without_matplotlib(monkeypatch: pytest.MonkeyPatch):
    for mod_name in list(sys.modules):
        if mod_name == "matplotlib" or mod_name.startswith("matplotlib."):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)
    monkeypatch.setitem(sys.modules, "matplotlib", None)
    monkeypatch.setitem(sys.modules, "matplotlib.pyplot", None)

    for target_mod in ("ai_waf.cli", "ai_waf.training.evaluate", "ai_waf.training"):
        monkeypatch.delitem(sys.modules, target_mod, raising=False)

    cli_mod = importlib.import_module("ai_waf.cli")
    eval_mod = importlib.import_module("ai_waf.training.evaluate")

    assert hasattr(cli_mod, "app")
    thresh = eval_mod.calibrate_threshold_for_fpr(
        [0, 1, 0, 1],
        np.array([[0.95, 0.05], [0.05, 0.95], [0.92, 0.08], [0.04, 0.96]]),
        benign_indices={0},
        max_fpr=0.01,
    )
    assert 0.5 <= thresh <= 0.99
