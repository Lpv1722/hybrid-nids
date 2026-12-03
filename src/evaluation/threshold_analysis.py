
import joblib
import numpy as np
import pandas as pd

from pathlib import Path
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)


ROOT = Path(__file__).resolve().parents[2]

DATA_PATH = ROOT / "data/evaluation/evaluation.csv"
MODEL_DIR = ROOT / "models/experiments"
OUTPUT_PATH = ROOT / "data/evaluation/threshold_comparison.csv"

CONTAMINATION_VALUES = [0.03, 0.05, 0.10, 0.15]


def main():
    df = pd.read_csv(DATA_PATH)
    train_df = pd.read_csv(ROOT / "data/training_flows.csv")

    y_true = df["label"].astype(int)
    results = []

    for model_name in ["baseline", "network_behavior", "reduced", "extended"]:
        pipeline = joblib.load(MODEL_DIR / f"{model_name}.joblib")

        features = list(pipeline.feature_names_in_)

        X_train = train_df[features]
        X_test = df[features]

        # Original model scores before threshold adjustment
        train_scores = pipeline.score_samples(X_train)
        test_scores = pipeline.score_samples(X_test)

        print(f"\nMODEL: {model_name}")
        print("-" * 55)

        for contamination in CONTAMINATION_VALUES:
            threshold = np.percentile(
                train_scores,
                contamination * 100
            )

            # Lower scores indicate more anomalous flows
            y_pred = (test_scores < threshold).astype(int)

            # Detection statistics by attack type
            scenario_df = pd.DataFrame({
                "attack_type": df["attack_type"],
                "predicted": y_pred,
                "score": test_scores
            })

            scenario_stats = (
                scenario_df.groupby("attack_type")
                .agg(
                    total=("predicted", "size"),
                    detected=("predicted", "sum"),
                    mean_score=("score", "mean")
                )
            )

            scenario_stats["detection_rate"] = (
                scenario_stats["detected"]
                / scenario_stats["total"] * 100
            )

            print(
                f"\nThreshold for contamination={contamination:.0%}:"
            )

            print(
                scenario_stats[
                    ["total", "detected", "detection_rate", "mean_score"]
                ].round(2).to_string()
            )

            # Overall evaluation metrics
            tn, fp, fn, tp = confusion_matrix(
                y_true, y_pred, labels=[0, 1]
            ).ravel()

            precision = precision_score(
                y_true, y_pred, zero_division=0
            )

            recall = recall_score(
                y_true, y_pred, zero_division=0
            )

            f1 = f1_score(
                y_true, y_pred, zero_division=0
            )

            fpr = fp / (fp + tn) if (fp + tn) else 0

            results.append({
                "model": model_name,
                "contamination": contamination,
                "threshold": threshold,
                "precision": precision,
                "recall": recall,
                "f1_score": f1,
                "fpr": fpr,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn
            })

            print(
                f"Contamination: {contamination:.0%} | "
                f"Precision: {precision:.2%} | "
                f"Recall: {recall:.2%} | "
                f"F1: {f1:.2%} | "
                f"FPR: {fpr:.2%}"
            )

    results_df = pd.DataFrame(results)
    results_df.to_csv(OUTPUT_PATH, index=False)

    print("\nResults saved to:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
