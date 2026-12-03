import argparse
import joblib
import pandas as pd

from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from src.detection.anomaly_detector import FEATURES

DATA_PATH = Path("data/training_flows.csv")
MODEL_PATH = Path("models/isolation_forest.joblib")


def main():
	parser = argparse.ArgumentParser()
	parser.add_argument("--input", default=str(DATA_PATH))
	parser.add_argument("--output", default=str(MODEL_PATH))
	parser.add_argument("--contamination", type=float, default=0.03)
	args = parser.parse_args()

	df = pd.read_csv(args.input)

	if df.empty:
		raise ValueError("Training dataset is empty")

	X = df[FEATURES].copy()

	pipeline = Pipeline([
		("imputer", SimpleImputer(strategy="median")),
		("model", IsolationForest(
			n_estimators=100,
			contamination=args.contamination,
			random_state=42
		))
	])

	pipeline.fit(X)

	output_path = Path(args.output)
	output_path.parent.mkdir(parents=True, exist_ok=True)

	joblib.dump(pipeline, output_path)

	print(f"Model trained on {len(X)} flows ({len(FEATURES)} features)")
	print(f"Model saved to {output_path}")


if __name__ == "__main__":
	main()
