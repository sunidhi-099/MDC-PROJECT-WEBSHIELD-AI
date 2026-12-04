"""Generate the synthetic dataset (if missing), train, evaluate and persist the risk model.

Usage:  python scripts/train_model.py [--regenerate]
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.ml.risk_model import train  # noqa: E402

if __name__ == "__main__":
    m = train(regenerate="--regenerate" in sys.argv)
    print(json.dumps({k: m[k] for k in ("data_source", "n_train", "n_test", "accuracy", "majority_baseline_accuracy", "macro_precision", "macro_recall", "macro_f1")}, indent=2))
    print("Confusion matrix (rows=true, cols=pred) labels:", m["labels"])
    for row in m["confusion_matrix"]:
        print(row)
    print("Saved model -> trained_models/risk_model.joblib, metrics -> trained_models/metrics.json")
