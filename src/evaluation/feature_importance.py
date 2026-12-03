
import joblib
import numpy as np
import pandas as pd

from pathlib import Path


MODEL_PATH = Path("models/isolation_forest.joblib")
DATA_PATH = Path("data/evaluation/evaluation.csv")

REPEATS = 5
RANDOM_STATE = 42


def main():
    pipeline = joblib.load(MODEL_PATH)
    df = pd.read_csv(DATA_PATH)

    # Get the features used during training
    features = list(pipeline.feature_names_in_)
    X = df[features].copy()

    # Original anomaly scores
    original_scores = pipeline.decision_function(X)

    rng = np.random.default_rng(RANDOM_STATE)

    results = []

    for feature in features:
        changes = []

        for _ in range(REPEATS):
            X_modified = X.copy()

            # Shuffle only one feature
            X_modified[feature] = rng.permutation(
                X_modified[feature].to_numpy()
            )

            new_scores = pipeline.decision_function(
                X_modified
            )

            # Average absolute change in anomaly score
            change = np.mean(
                np.abs(new_scores - original_scores)
            )

            changes.append(change)

        results.append({
            "feature": feature,
            "importance": np.mean(changes),
            "std": np.std(changes)
        })

    results_df = pd.DataFrame(results)

    results_df = results_df.sort_values(
        "importance",
        ascending=False
    )

    print("\nFEATURE SENSITIVITY ANALYSIS")
    print("=" * 45)

    print(
        results_df.to_string(
            index=False,
            float_format=lambda x: f"{x:.6f}"
        )
    )

    output = Path("data/evaluation/feature_importance.csv")

    results_df.to_csv(output, index=False)

    print(f"\nResults saved to {output}")


if __name__ == "__main__":
    main()
