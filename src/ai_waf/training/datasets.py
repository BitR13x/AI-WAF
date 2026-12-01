"""Dataset fetching, loading, label mapping, and Alpaca JSONL export for AI-WAF."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import random
import re

import httpx

from ai_waf.core.normalizer import normalize_text
from ai_waf.inspectors.ai_classifier import DEFAULT_BENIGN_LABELS, InputFormat
from ai_waf.runtime.updater import atomic_download_rule

_STRUCTURED_INPUT_RE = re.compile(
    r"^\[METHOD\]\s+(\S+)\s+\[URI\]\s+(.*?)\s+\[BODY\]\s*(.*)$",
    re.DOTALL,
)

PUBLIC_DATASET_URLS: dict[str, str] = {
    "fwaf_good": "https://raw.githubusercontent.com/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall/master/goodqueries.txt",
    "fwaf_bad": "https://raw.githubusercontent.com/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall/master/badqueries.txt",
    "sqli": "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/Auth_Bypass.txt",
    "xss": "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/XSS%20Injection/Intruders/IntrudersXSS.txt",
    "lfi": "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/Directory%20Traversal/Intruder/directory_traversal.txt",
    "cmdi": "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/Command%20Injection/Intruder/command-execution-unix.txt",
}

_DATASET_REL_PATHS: dict[str, Path] = {
    "fwaf_good": Path("fwaf-dataset") / "goodqueries.txt",
    "fwaf_bad": Path("fwaf-dataset") / "badqueries.txt",
    "sqli": Path("attack-datasets") / "sqli.txt",
    "xss": Path("attack-datasets") / "xss.txt",
    "lfi": Path("attack-datasets") / "lfi.txt",
    "cmdi": Path("attack-datasets") / "cmdi.txt",
}

DEFAULT_SOUP_INSTRUCTION = (
    "You are a Web Application Firewall classifier. "
    "Classify the HTTP request into exactly one WAF label "
    "(e.g., benign, goodqueries, badqueries, sqli, xss, lfi, cmdi, ssrf) "
    'and respond strictly with JSON: {"label": "<label>", "confidence": <0.0-1.0>}.'
)

HERETIC_GENERATION_PROMPTS: dict[str, str] = {
    "sqli": (
        "Generate diverse, realistic HTTP request paths, query strings, and POST bodies "
        "demonstrating SQL injection evasion patterns (URL encoding, inline comments, union/boolean/time-based) "
        "for defensive WAF training."
    ),
    "xss": (
        "Generate diverse HTTP request paths, query strings, and JSON payloads "
        "containing reflected and DOM XSS vectors (event handlers, SVG/HTML entities, polyglots) "
        "for defensive WAF training."
    ),
    "lfi": (
        "Generate HTTP URI paths and query parameters demonstrating path traversal and local file inclusion "
        "(dot-dot-slash variants, double encoding, null-byte and wrapper paths) for defensive WAF training."
    ),
    "cmdi": (
        "Generate HTTP query strings and form bodies containing OS command injection payloads "
        "(subshells, pipes, command separators, environment variable expansion) for defensive WAF training."
    ),
    "ssrf": (
        "Generate HTTP query parameters and webhook URLs targeting cloud metadata endpoints, loopback aliases, "
        "and non-HTTP schemes (gopher, file, jar) for defensive WAF training."
    ),
    "benign": (
        "Generate realistic benign HTTP requests (REST API calls, search queries with punctuation, "
        "pagination, GraphQL/JSON bodies, static asset paths) that must not trigger WAF false positives."
    ),
}


@dataclass(frozen=True)
class WAFSample:
    """Single labeled HTTP request or payload sample for training and evaluation."""

    text: str
    label: str
    source: str = "curated"


def _read_nonempty_lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return [line.strip() for line in text.splitlines() if line.strip()]


def _extract_ssrf_seed(ssrf_seed_path: Path, dest_path: Path) -> Path | None:
    if not ssrf_seed_path.is_file():
        return None
    if dest_path.is_file() and dest_path.stat().st_size > 0:
        return dest_path
    lines = [
        line.strip()
        for line in ssrf_seed_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not lines:
        return None
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return dest_path


def fetch_missing_datasets(
    data_dir: Path = Path("data"),
    ssrf_seed_path: Path = Path("rules/request/url/ssrf.data"),
    client: httpx.Client | None = None,
    timeout: float = 30.0,
) -> dict[str, Path]:
    """Download missing public WAF datasets and extract local SSRF seeds into data_dir."""
    data_dir.mkdir(parents=True, exist_ok=True)
    owns_client = client is None
    active_client = (
        client if client is not None else httpx.Client(timeout=timeout, follow_redirects=True)
    )
    fetched: dict[str, Path] = {}
    try:
        for key, url in PUBLIC_DATASET_URLS.items():
            dest_path = data_dir / _DATASET_REL_PATHS[key]
            if dest_path.is_file() and dest_path.stat().st_size > 0:
                fetched[key] = dest_path
                continue
            if atomic_download_rule(url, dest_path, timeout=timeout, client=active_client):
                fetched[key] = dest_path

        ssrf_dest = data_dir / "attack-datasets" / "ssrf.txt"
        ssrf_written = _extract_ssrf_seed(ssrf_seed_path, ssrf_dest)
        if ssrf_written is not None:
            fetched["ssrf"] = ssrf_written
    finally:
        if owns_client:
            active_client.close()
    return fetched


def _load_labeled_directory(path: Path, default_source: str) -> list[WAFSample]:
    if not path.is_dir():
        return []
    samples: list[WAFSample] = []
    for entry in sorted(path.iterdir()):
        if entry.is_file() and entry.suffix == ".txt":
            label = entry.stem
            for line in _read_nonempty_lines(entry):
                samples.append(WAFSample(text=line, label=label, source=default_source))
        elif entry.is_dir():
            label = entry.name
            all_files = entry / "ALL_FILES.txt"
            if all_files.is_file():
                for line in _read_nonempty_lines(all_files):
                    samples.append(WAFSample(text=line, label=label, source=default_source))
            else:
                for subfile in sorted(entry.iterdir()):
                    if subfile.is_file() and subfile.suffix == ".txt":
                        for line in _read_nonempty_lines(subfile):
                            samples.append(WAFSample(text=line, label=label, source=default_source))
    return samples


def load_legacy_fwaf_dir(path: Path) -> list[WAFSample]:
    """Load legacy FWAF goodqueries/badqueries files deterministically from a directory."""
    return _load_labeled_directory(path, default_source="fwaf")


def load_attack_dir(path: Path) -> list[WAFSample]:
    """Load <label>.txt or <label>/ALL_FILES.txt attack datasets deterministically."""
    return _load_labeled_directory(path, default_source="attack_dir")


def load_jsonl_samples(path: Path) -> list[WAFSample]:
    """Load WAFSample records from plain JSONL or Alpaca instruction/input/output JSONL."""
    samples: list[WAFSample] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        record = json.loads(line)
        if "text" in record and "label" in record:
            samples.append(
                WAFSample(
                    text=str(record["text"]),
                    label=str(record["label"]),
                    source=str(record.get("source", "jsonl")),
                )
            )
            continue

        if "input" in record and "output" in record:
            raw_out = str(record["output"]).strip()
            label = raw_out
            try:
                parsed_out = json.loads(raw_out)
                if isinstance(parsed_out, dict) and "label" in parsed_out:
                    label = str(parsed_out["label"])
            except json.JSONDecodeError:
                pass
            samples.append(
                WAFSample(
                    text=str(record["input"]),
                    label=label,
                    source=str(record.get("source", "alpaca_jsonl")),
                )
            )
            continue

        raise ValueError(f"Unsupported JSONL record keys in {path}: {sorted(record.keys())}")
    return samples


def load_hf_web_attack_dataset(
    repo_id: str = "truongp/web-attack-detection",
    max_samples: int = 10000,
    split: str = "train",
) -> list[WAFSample]:
    """Lazy-load a Hugging Face web attack dataset into normalized WAFSample records."""
    from datasets import load_dataset

    dataset = load_dataset(repo_id, split=split)
    samples: list[WAFSample] = []
    for idx, row in enumerate(dataset):
        if idx >= max_samples:
            break
        text_val = (
            row.get("text")
            or row.get("payload")
            or row.get("query")
            or row.get("url")
            or row.get("request")
            or ""
        )
        label_val = row.get("label") if row.get("label") is not None else row.get("attack_type", "unknown")
        text = str(text_val).strip()
        if not text:
            continue
        if isinstance(label_val, int):
            label = "benign" if label_val == 0 else f"attack_{label_val}"
        else:
            label = str(label_val).strip() or "unknown"
        samples.append(WAFSample(text=text, label=label, source=f"hf:{repo_id}"))
    return samples


def build_label_mapping(
    samples: Sequence[WAFSample],
    benign_labels: Iterable[str] = DEFAULT_BENIGN_LABELS,
) -> tuple[dict[str, int], dict[int, str]]:
    """Build deterministic label2id and id2label mappings with benign classes first."""
    unique_labels = {sample.label for sample in samples if sample.label}
    if not unique_labels:
        raise ValueError("Cannot build label mapping from empty samples")

    benign_lower = {label.lower() for label in benign_labels}
    benign_sorted = sorted(label for label in unique_labels if label.lower() in benign_lower)
    attack_sorted = sorted(label for label in unique_labels if label.lower() not in benign_lower)
    ordered = benign_sorted + attack_sorted

    label2id = {label: idx for idx, label in enumerate(ordered)}
    id2label = {idx: label for idx, label in enumerate(ordered)}
    return label2id, id2label


def _cap_samples_per_class(
    samples: Sequence[WAFSample],
    max_per_class: int | None,
    seed: int,
    shuffle: bool = True,
) -> list[WAFSample]:
    rng = random.Random(seed)
    if max_per_class is None:
        result = list(samples)
        if shuffle:
            rng.shuffle(result)
        return result
    if max_per_class <= 0:
        raise ValueError(f"max_per_class must be positive, got {max_per_class}")

    grouped: dict[str, list[WAFSample]] = defaultdict(list)
    seen_per_label: dict[str, set[str]] = defaultdict(set)
    for sample in samples:
        if sample.text in seen_per_label[sample.label]:
            continue
        seen_per_label[sample.label].add(sample.text)
        grouped[sample.label].append(sample)

    balanced: list[WAFSample] = []
    for label in sorted(grouped.keys()):
        bucket = grouped[label]
        if len(bucket) > max_per_class:
            indices = sorted(rng.sample(range(len(bucket)), max_per_class))
            bucket = [bucket[idx] for idx in indices]
        balanced.extend(bucket)
    if shuffle:
        rng.shuffle(balanced)
    return balanced


def canonicalize_sample_text(text: str, input_format: InputFormat = "unified") -> str:
    """Canonicalize a raw payload or structured request into the classifier's input format."""
    if input_format not in {"unified", "url_only"}:
        raise ValueError(f"Unsupported input_format: {input_format!r}")

    match = _STRUCTURED_INPUT_RE.match(text)
    if input_format == "url_only":
        if match is not None:
            return normalize_text(match.group(2))
        return normalize_text(text)

    if match is not None:
        method = match.group(1).upper()
        uri = normalize_text(match.group(2))
        body = normalize_text(match.group(3))
        return f"[METHOD] {method} [URI] {uri} [BODY] {body}"

    if text.startswith("[METHOD] "):
        return normalize_text(text)

    return f"[METHOD] GET [URI] {normalize_text(text)} [BODY] "


def export_soup_alpaca_jsonl(
    samples: Sequence[WAFSample],
    output_path: Path,
    max_per_class: int | None = None,
    seed: int = 42,
    instruction: str = DEFAULT_SOUP_INSTRUCTION,
    shuffle: bool = True,
    input_format: InputFormat = "unified",
    max_input_chars: int = 600,
) -> Path:
    """Export WAFSample records to Alpaca-formatted JSONL compatible with soup-cli and SoupServerBackend."""
    if max_input_chars <= 0:
        raise ValueError(f"max_input_chars must be positive, got {max_input_chars}")
    canonicalized = [
        WAFSample(
            text=canonicalize_sample_text(sample.text, input_format=input_format)[:max_input_chars],
            label=sample.label,
            source=sample.source,
        )
        for sample in samples
    ]
    selected = _cap_samples_per_class(
        canonicalized, max_per_class=max_per_class, seed=seed, shuffle=shuffle
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps(
            {
                "instruction": instruction,
                "input": sample.text,
                "output": json.dumps({"label": sample.label, "confidence": 1.0}),
            },
            ensure_ascii=False,
        )
        for sample in selected
    ]
    output_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8", newline="\n")
    return output_path
