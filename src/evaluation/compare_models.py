
import joblib
import pandas as pd

from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
	precision_score,
	recall_score,
	f1_score,
	confusion_matrix
)


ROOT = Path(__file__).resolve().parents[2]

TRAIN_PATH = ROOT / "data/training_flows.csv"
TEST_PATH = ROOT / "data/evaluation/evaluation.csv"
OUTPUT_DIR = ROOT / "models/experiments"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


FEATURE_SETS = {
	"baseline": [
		"packet_count",
		"total_bytes",
		"duration",
		"avg_packet_size",
		"fwd_packets",
		"bwd_packets",
		"fwd_bytes",
		"bwd_bytes",
		"byte_ratio",
		"syn_count",
		"ack_count",
		"fin_count",
		"rst_count",
		"unique_dst_ports",
		"unique_dst_ips",
		"connection_count",
		"syn_only_count"
	],

	"network_behavior": [
		"duration",
		"syn_count",
		"ack_count",
		"rst_count",
		"unique_dst_ports",
		"unique_dst_ips",
		"connection_count",
		"syn_only_count"
	],

	"reduced": [
		"packet_count",
		"total_bytes",
		"duration",
		"avg_packet_size",
		"byte_ratio",
		"syn_count",
		"ack_count",
		"rst_count",
		"unique_dst_ports",
		"unique_dst_ips",
		"syn_only_count"
	],

	"extended": [
		"packet_count",
		"total_bytes",
		"duration",
		"avg_packet_size",
		"fwd_packets",
		"bwd_packets",
		"fwd_bytes",
		"bwd_bytes",
		"byte_ratio",
		"syn_count",
		"ack_count",
		"fin_count",
		"rst_count",
		"unique_dst_ports",
		"unique_dst_ips",
		"connection_count",
		"syn_only_count",
		"successful_connections",
		"rejected_connections",
		"failed_connection_ratio"
	],

	"extended_host_scan": [
		"packet_count",
		"total_bytes",
		"duration",
		"avg_packet_size",
		"fwd_packets",
		"bwd_packets",
		"fwd_bytes",
		"bwd_bytes",
		"byte_ratio",
		"syn_count",
		"ack_count",
		"fin_count",
		"rst_count",
		"unique_dst_ports",
		"unique_dst_ips",
		"connection_count",
		"syn_only_count",
		"successful_connections",
		"rejected_connections",
		"failed_connection_ratio",
		"host_scan_indicator"
	]
}


def main():
	train_df = pd.read_csv(TRAIN_PATH)
	test_df = pd.read_csv(TEST_PATH)

	for df in (train_df, test_df):
		df["host_scan_indicator"] = (
			df["unique_dst_ips"] *
			df["failed_connection_ratio"]
		)

	y_true = test_df["label"].astype(int)

	summary = []

	for name, features in FEATURE_SETS.items():
		print(f"\nTraining: {name}", flush=True)
		print(f"Features: {len(features)}")

		X_train = train_df[features].copy()
		X_test = test_df[features].copy()

		pipeline = Pipeline([
			("imputer", SimpleImputer(strategy="median")),
			("model", IsolationForest(
				n_estimators=100,
				contamination=0.03,
				random_state=42
			))
		])

		pipeline.fit(X_train)

		predictions = pipeline.predict(X_test)
		y_pred = (predictions == -1).astype(int)

		scores = pipeline.decision_function(X_test)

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

		fpr = fp / (fp + tn) if fp + tn else 0

		print(f"Precision: {precision:.2%}")
		print(f"Recall:    {recall:.2%}")
		print(f"F1-score:  {f1:.2%}")
		print(f"FPR:       {fpr:.2%}")
		print(f"TP: {tp}, FP: {fp}, FN: {fn}, TN: {tn}")

		summary.append({
			"model": name,
			"features": len(features),
			"precision": precision,
			"recall": recall,
			"f1_score": f1,
			"fpr": fpr
		})

		scenario_results = test_df[
			["attack_type", "label"]
		].copy()

		scenario_results["predicted"] = y_pred
		scenario_results["anomaly_score"] = scores

		print("\nDetection by scenario:")

		print(
			scenario_results.groupby("attack_type")
			.agg(
				total=("predicted", "size"),
				flagged=("predicted", "sum"),
				mean_score=("anomaly_score", "mean")
			)
			.round(4)
			.to_string()
		)

		joblib.dump(
			pipeline,
			OUTPUT_DIR / f"{name}.joblib"
		)

	results = pd.DataFrame(summary)

	results.to_csv(
		ROOT / "data/evaluation/model_comparison.csv",
		index=False
	)

	print("\nMODEL COMPARISON")
	print("=" * 60)
	print(results.round(4).to_string(index=False))


if __name__ == "__main__":
	main()
