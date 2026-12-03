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
    canonicalize_sample_text,
    export_soup_alpaca_jsonl,
    fetch_missing_datasets,
    load_attack_dir,
    load_jsonl_samples,
    load_legacy_fwaf_dir,
)
from ai_waf.training.evaluate import calibrate_threshold_for_fpr, generate_training_graphs
from ai_waf.training.export import export_waf_bundle
from ai_waf.training.soup import greedy_soup, uniform_soup, validate_soup_config
from ai_waf.training.train import (
    TrainingConfig,
    load_combined_samples,
    select_device,
    stratified_train_val_split,
    train_sequence_classifier,
)


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_soup_yaml_schema_and_alpaca_export_and_dataset_fetcher(tmp_path: Path):
    cfg = validate_soup_config(REPO_ROOT / "config" / "soup.yaml")
    assert "heretic" in cfg["base"].lower()
    assert (
        cfg["task"] == "sft"
        and cfg["data"]["format"] == "alpaca"
        and cfg["training"]["quantization"] == "4bit"
        and "lora" in cfg["training"]
    )

    def mock_dl(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="/index.html\n/login?user=admin\n")

    with httpx.Client(transport=httpx.MockTransport(mock_dl)) as dl_client:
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


def test_canonicalize_sample_text_unified_alpaca_stratified_split_and_invalid_export(tmp_path: Path):
    assert (
        canonicalize_sample_text("/search?q=%27%20OR%201%3D1--")
        == "[METHOD] GET [URI] /search?q=' OR 1=1-- [BODY] "
    )
    assert (
        canonicalize_sample_text("[METHOD] post [URI] /login [BODY] user=admin%27")
        == "[METHOD] POST [URI] /login [BODY] user=admin'"
    )
    assert canonicalize_sample_text("[METHOD] GET [URI] /a%2Fb [BODY] ", input_format="url_only") == "/a/b"

    raw_samples = [
        WAFSample("/search?q=%27", "sqli"),
        WAFSample("/home", "goodqueries"),
    ]
    out_path = export_soup_alpaca_jsonl(raw_samples, tmp_path / "canonical.jsonl")
    records = [json.loads(ln) for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert all(rec["input"].startswith("[METHOD] GET [URI] ") and rec["input"].endswith(" [BODY] ") for rec in records)
    assert any(rec["input"] == "[METHOD] GET [URI] /search?q=' [BODY] " for rec in records)

    # Capping + stratified split preserves minority class proportionally
    fwaf_dir = tmp_path / "fwaf-dataset"
    attack_dir = tmp_path / "attack-datasets"
    fwaf_dir.mkdir(parents=True)
    attack_dir.mkdir(parents=True)
    (fwaf_dir / "goodqueries.txt").write_text("\n".join(f"/p/{i}" for i in range(250)), encoding="utf-8")
    (attack_dir / "sqli.txt").write_text("\n".join(f"' OR {i}={i}" for i in range(78)), encoding="utf-8")

    capped = load_combined_samples(
        tmp_path,
        fetch_missing=False,
        max_samples_per_class=100,
        seed=42,
        input_format="unified",
    )
    assert sum(1 for s in capped if s.label == "goodqueries") == 100
    assert sum(1 for s in capped if s.label == "sqli") == 78
    assert all(s.text.startswith("[METHOD] GET [URI] ") for s in capped)

    train_split, val_split = stratified_train_val_split(capped, val_split=0.2, seed=42)
    assert sum(1 for s in val_split if s.label == "sqli") == 16
    assert sum(1 for s in train_split if s.label == "sqli") == 62
    assert sum(1 for s in val_split if s.label == "goodqueries") == 20
    assert sum(1 for s in train_split if s.label == "goodqueries") == 80
    assert TrainingConfig().max_samples_per_class == 10000

    with pytest.raises(ValueError, match="Unsupported export_type"):
        train_sequence_classifier(TrainingConfig(data_dir=tmp_path, export_type="invalid_format"))


def test_export_waf_bundle_quantize_int8_and_notebook_valid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import types

    nbformat = pytest.importorskip("nbformat")
    nb_path = REPO_ROOT / "notebooks" / "colab_heretic_soup_pipeline.ipynb"
    nb = nbformat.read(str(nb_path), as_version=4)
    cell_sources = "\n".join(cell.source for cell in nb.cells)
    assert "ai-waf[onnx]" not in cell_sources
    assert "onnxruntime" in cell_sources and "tokenizers" in cell_sources
    assert "OFFLINE DEMO FALLBACK" in cell_sources
    assert "quantize_int8=True" in cell_sources

    (tmp_path / "model.onnx").write_bytes(b"fp32-onnx-bytes")
    quant_calls: list[tuple[str, str, object]] = []

    fake_quant_mod = types.ModuleType("onnxruntime.quantization")
    fake_quant_mod.QuantType = types.SimpleNamespace(QInt8="QInt8")

    def fake_quantize_dynamic(model_input: str, model_output: str, weight_type=None):
        quant_calls.append((model_input, model_output, weight_type))
        Path(model_output).write_bytes(b"int8-quant-bytes")

    fake_quant_mod.quantize_dynamic = fake_quantize_dynamic
    monkeypatch.setitem(sys.modules, "onnxruntime.quantization", fake_quant_mod)

    manifest = export_waf_bundle(
        output_dir=tmp_path,
        id2label={0: "benign", 1: "sqli"},
        model_type="onnx",
        quantize_int8=True,
    )
    assert manifest.model_type == "onnx"
    assert (tmp_path / "model.quant.onnx").is_file()
    assert quant_calls == [(str(tmp_path / "model.onnx"), str(tmp_path / "model.quant.onnx"), "QInt8")]


def test_enriched_corpus_builder_decollision_envelopes_and_zero_leakage(tmp_path: Path):
    from ai_waf.training.corpus_builder import (
        ENRICHED_PUBLIC_URLS,
        build_enriched_waf_corpus,
        parse_raw_http_requests,
        wrap_payload_in_http_context,
    )

    csic_raw = (
        "GET http://localhost:8080/shop/items?id=10 HTTP/1.1\r\n"
        "Host: localhost:8080\r\n\r\n"
        "POST http://localhost:8080/shop/checkout HTTP/1.1\r\n"
        "Host: localhost:8080\r\n"
        "Content-Length: 23\r\n\r\n"
        "item=book&quantity=2&ok\r\n"
    )
    parsed_csic = parse_raw_http_requests(csic_raw)
    assert parsed_csic == [
        "[METHOD] GET [URI] /shop/items?id=10 [BODY] ",
        "[METHOD] POST [URI] /shop/checkout [BODY] item=book&quantity=2&ok",
    ]

    envelopes = {wrap_payload_in_http_context(f"payload_{i}", seed_salt="sqli") for i in range(80)}
    assert any(e.startswith("[METHOD] GET ") for e in envelopes)
    assert any(e.startswith("[METHOD] POST ") and '"client": "web-app"' in e for e in envelopes)
    assert any(e.startswith("[METHOD] POST ") and "&submit=1" in e for e in envelopes)

    def mock_enriched_dl(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("payload_full.csv"):
            rows = ["payload,length,attack_type,label"]
            rows += [f"benign_param_{i},14,norm,norm" for i in range(60)]
            rows += [f"1' OR {i}={i}--,12,sqli,anom" for i in range(40)]
            return httpx.Response(200, text="\n".join(rows) + "\n")
        if url.endswith("all.csv"):
            rows = ["Payload,Label,text_label,ID"]
            rows += [f"user=alice_{i}&lang=en,0,normal,{i}" for i in range(40)]
            rows += [f"<svg onload=alert({i})>,1,XSS,{i}" for i in range(40)]
            return httpx.Response(200, text="\n".join(rows) + "\n")
        if "normalTrafficTraining" in url:
            return httpx.Response(200, text=csic_raw)
        if url.endswith("badqueries.txt"):
            # First line collides with SQLi and must be filtered out; second is a clean probe
            return httpx.Response(200, text="/?id=1 UNION SELECT username FROM users\n/.git/config\n/.env.local\n")
        return httpx.Response(200, text="\n".join(f"sample_{url.split('/')[-1]}_{i}" for i in range(30)) + "\n")

    assert len(ENRICHED_PUBLIC_URLS) >= 15
    mock_client = httpx.Client(transport=httpx.MockTransport(mock_enriched_dl))
    with mock_client:
        paths = build_enriched_waf_corpus(
            data_dir=tmp_path / "data",
            train_per_attack_class=20,
            train_benign_count=30,
            test_per_class=5,
            seed=42,
            client=mock_client,
        )
    train_loaded = load_jsonl_samples(paths["curated_train"])
    test_loaded = load_jsonl_samples(paths["eval_test"])
    soup_loaded = load_jsonl_samples(paths["soup_train"])
    assert len(train_loaded) == len(soup_loaded) > 0
    assert len(test_loaded) > 0

    train_texts = {s.text.lower() for s in train_loaded}
    test_texts = {s.text.lower() for s in test_loaded}
    assert train_texts.isdisjoint(test_texts)

    for s in train_loaded + test_loaded:
        if s.label == "badqueries":
            assert "union select" not in s.text.lower()

    preferred = load_combined_samples(tmp_path / "data", fetch_missing=False)
    assert len(preferred) == len(train_loaded)
