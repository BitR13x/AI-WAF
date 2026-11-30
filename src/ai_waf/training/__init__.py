"""Modular training, dataset preparation, model soup, evaluation, and export utilities."""

from ai_waf.training.datasets import (
    DEFAULT_SOUP_INSTRUCTION,
    HERETIC_GENERATION_PROMPTS,
    PUBLIC_DATASET_URLS,
    WAFSample,
    build_label_mapping,
    export_soup_alpaca_jsonl,
    fetch_missing_datasets,
    load_attack_dir,
    load_hf_web_attack_dataset,
    load_jsonl_samples,
    load_legacy_fwaf_dir,
)
from ai_waf.training.evaluate import (
    calibrate_threshold_for_fpr,
    compute_classification_metrics,
    generate_training_graphs,
)
from ai_waf.training.export import export_waf_bundle
from ai_waf.training.soup import greedy_soup, uniform_soup, validate_soup_config
from ai_waf.training.train import select_device

__all__ = [
    "DEFAULT_SOUP_INSTRUCTION",
    "HERETIC_GENERATION_PROMPTS",
    "PUBLIC_DATASET_URLS",
    "WAFSample",
    "build_label_mapping",
    "calibrate_threshold_for_fpr",
    "compute_classification_metrics",
    "export_soup_alpaca_jsonl",
    "export_waf_bundle",
    "fetch_missing_datasets",
    "generate_training_graphs",
    "greedy_soup",
    "load_attack_dir",
    "load_hf_web_attack_dataset",
    "load_jsonl_samples",
    "load_legacy_fwaf_dir",
    "select_device",
    "uniform_soup",
    "validate_soup_config",
]
