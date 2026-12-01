"""Soup-cli YAML validation and Uniform/Greedy Model Soup merging."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import numpy as np
import yaml

ALLOWED_SOUP_KEYS: frozenset[str] = frozenset(
    {
        "base",
        "task",
        "modality",
        "backend",
        "data",
        "training",
        "output",
        "experiment_name",
        "eval",
        "advise",
    }
)
REQUIRED_SOUP_KEYS: frozenset[str] = frozenset({"base", "task", "data", "output"})


def validate_soup_config(config_path: Path) -> dict[str, Any]:
    """Load and strictly validate a soup-cli YAML config against allowed top-level keys."""
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected YAML mapping in {config_path}, got {type(raw).__name__}")

    unknown_keys = sorted(set(raw.keys()) - ALLOWED_SOUP_KEYS)
    if unknown_keys:
        raise ValueError(f"Unknown soup-cli config keys in {config_path}: {unknown_keys}")

    missing_keys = sorted(REQUIRED_SOUP_KEYS - set(raw.keys()))
    if missing_keys:
        raise ValueError(f"Missing required soup-cli config keys in {config_path}: {missing_keys}")

    if not isinstance(raw["data"], dict) or "train" not in raw["data"] or "format" not in raw["data"]:
        raise ValueError("soup-cli config 'data' section must define 'train' and 'format'")

    return raw


def _is_torch_tensor(value: Any) -> bool:
    return type(value).__module__.startswith("torch") and hasattr(value, "detach")


def _clone_value(value: Any) -> Any:
    if _is_torch_tensor(value):
        return value.detach().clone()
    if isinstance(value, np.ndarray):
        return value.copy()
    return value


def _validate_state_dicts(state_dicts: Sequence[Mapping[str, Any]]) -> list[str]:
    if not state_dicts:
        raise ValueError("state_dicts must not be empty")
    expected_keys = sorted(state_dicts[0].keys())
    expected_set = set(expected_keys)
    for idx, sd in enumerate(state_dicts[1:], start=1):
        current_set = set(sd.keys())
        if current_set != expected_set:
            missing = sorted(expected_set - current_set)
            extra = sorted(current_set - expected_set)
            raise ValueError(
                f"State dict at index {idx} has mismatched keys (missing={missing}, extra={extra})"
            )
    return expected_keys


def _average_values(values: Sequence[Any]) -> Any:
    first = values[0]
    if _is_torch_tensor(first):
        import torch

        stacked = torch.stack([v.detach().to(dtype=torch.float32) for v in values], dim=0)
        mean_val = stacked.mean(dim=0)
        if first.is_floating_point():
            return mean_val.to(dtype=first.dtype)
        return mean_val.round().to(dtype=first.dtype)

    if isinstance(first, np.ndarray):
        arrays = [np.asarray(v) for v in values]
        stacked = np.stack([arr.astype(np.float64) for arr in arrays], axis=0)
        mean_arr = np.mean(stacked, axis=0)
        if np.issubdtype(first.dtype, np.floating):
            return mean_arr.astype(first.dtype)
        return np.rint(mean_arr).astype(first.dtype)

    if isinstance(first, (int, float)):
        mean_scalar = float(np.mean([float(v) for v in values]))
        return int(round(mean_scalar)) if isinstance(first, int) and not isinstance(first, bool) else mean_scalar

    return _clone_value(first)


def uniform_soup(state_dicts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Average model state dictionaries uniformly after verifying matching parameter keys."""
    keys = _validate_state_dicts(state_dicts)
    return {key: _average_values([sd[key] for sd in state_dicts]) for key in keys}


def greedy_soup(
    state_dicts: Sequence[Mapping[str, Any]],
    score_fn: Callable[[dict[str, Any]], float],
) -> tuple[dict[str, Any], list[int]]:
    """Greedily merge checkpoints in descending score order, keeping only non-degrading merges."""
    keys = _validate_state_dicts(state_dicts)
    individual_scores = [float(score_fn({k: _clone_value(v) for k, v in sd.items()})) for sd in state_dicts]
    ranked_indices = sorted(range(len(state_dicts)), key=lambda idx: individual_scores[idx], reverse=True)

    best_idx = ranked_indices[0]
    kept_indices = [best_idx]
    best_score = individual_scores[best_idx]
    best_soup = {key: _clone_value(state_dicts[best_idx][key]) for key in keys}

    for candidate_idx in ranked_indices[1:]:
        trial_indices = kept_indices + [candidate_idx]
        candidate_soup = uniform_soup([state_dicts[idx] for idx in trial_indices])
        candidate_score = float(score_fn(candidate_soup))
        if candidate_score > best_score:
            kept_indices = trial_indices
            best_score = candidate_score
            best_soup = candidate_soup

    return best_soup, kept_indices
