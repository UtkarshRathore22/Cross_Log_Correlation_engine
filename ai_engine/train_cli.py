"""
ONGC Cybersecurity Platform - ML Training CLI
==============================================
Command-line utility to train threat prediction models on custom log datasets.
"""

import argparse
import sys
import os

# Add project root to path for module imports
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from ai_engine.dataset_parser import parse_log_dataset
from ai_engine.predictor import ThreatPredictor, TECHNIQUE_LABELS


def main():
    parser = argparse.ArgumentParser(
        description="Train ONGC Cyber Defense Threat Prediction Models on a log dataset."
    )
    parser.add_argument(
        "--dataset",
        required=True,
        help="Path to the dataset file (CSV or JSON format)."
    )
    parser.add_argument(
        "--test-size",
        type=float,
        default=0.2,
        help="Proportion of the dataset to include in the test split (default: 0.2)."
    )
    parser.add_argument(
        "--model-dir",
        default=None,
        help="Directory to save the trained model. (Defaults to models/trained)."
    )

    args = parser.parse_args()

    print(f"[*] Ingesting dataset from: {args.dataset}")
    try:
        X, y = parse_log_dataset(args.dataset)
    except Exception as e:
        print(f"[!] Error parsing dataset: {e}")
        sys.exit(1)

    print(f"[*] Successfully parsed {len(X)} training sequences.")

    if len(X) < 10:
        print("[!] Warning: Dataset is too small. Please provide more log events.")
        sys.exit(1)

    # Initialize predictor
    predictor = ThreatPredictor(model_dir=args.model_dir)

    print("[*] Training models...")
    try:
        results = predictor.train_on_data(X, y, test_size=args.test_size)
    except Exception as e:
        print(f"[!] Training failed: {e}")
        sys.exit(1)

    print("\n[+] Training Complete!")
    print(f"    - Training Accuracy: {results['train_accuracy'] * 100:.2f}%")
    print(f"    - Testing Accuracy:  {results['test_accuracy'] * 100:.2f}%")

    print("[*] Saving model weights to disk...")
    try:
        predictor.save_model()
        print(f"[+] Model saved successfully in: {predictor.model_dir}")
    except Exception as e:
        print(f"[!] Failed to save model: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
