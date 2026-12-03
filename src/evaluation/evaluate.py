
import pandas as pd

from pathlib import Path
from sklearn.metrics import (
	precision_score,
	recall_score,
	f1_score,
	accuracy_score,
	confusion_matrix
)


DATA_PATH = Path("data/evaluation/evaluation.csv")


def evaluate_model(name, y_true, y_pred):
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

	accuracy = accuracy_score(y_true, y_pred)

	fpr = fp / (fp + tn) if (fp + tn) else 0

	print(f"\n{name}")
	print("-" * 35)
	print(f"Precision: {precision:.2%}")
	print(f"Recall:    {recall:.2%}")
	print(f"F1-score:  {f1:.2%}")
	print(f"Accuracy:  {accuracy:.2%}")
	print(f"FPR:       {fpr:.2%}")

	print(f"TP: {tp} | FP: {fp}")
	print(f"FN: {fn} | TN: {tn}")


def main():
	df = pd.read_csv(DATA_PATH)

	required = [
		"label",
		"ml_status",
		"rule_alert",
		"status",
		"attack_type"
	]

	missing = set(required) - set(df.columns)

	if missing:
		raise ValueError(f"Missing columns: {missing}")

	y_true = df["label"].astype(int)

	ml_pred = (
		df["ml_status"] == "Anomaly"
	).astype(int)

	rule_pred = (
		df["rule_alert"].fillna("").astype(str).str.strip() != ""
	).astype(int)

	hybrid_pred = (
		(ml_pred == 1) | (rule_pred == 1)
	).astype(int)

	print("HYBRID NIDS EVALUATION")
	print("=" * 35)
	print(f"Total flows: {len(df)}")

	evaluate_model("Isolation Forest", y_true, ml_pred)
	evaluate_model("Rule Engine", y_true, rule_pred)
	evaluate_model("Hybrid Detection", y_true, hybrid_pred)

	print("\nDetection by scenario")
	print("-" * 35)

	for scenario, group in df.groupby("attack_type"):
		print(
			f"{scenario}: "
			f"{(group['status'] == 'Anomaly').sum()}"
			f"/{len(group)} flagged"
		)


if __name__ == "__main__":
	main()
