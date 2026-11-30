"""Legacy entrypoint wrapper delegating training to ai_waf.training.train."""

from __future__ import annotations

from pathlib import Path

from ai_waf.training.train import TrainingConfig, train_sequence_classifier


def main() -> None:
    """Run sequence-classifier training using the modular ai_waf.training pipeline."""
    config = TrainingConfig(
        data_dir=Path("data"),
        output_dir=Path("results/distilbert-waf"),
    )
    manifest = train_sequence_classifier(config)
    print(f"Exported WAF model bundle ({manifest.model_type}) with threshold={manifest.threshold:.3f}")


if __name__ == "__main__":
    main()
