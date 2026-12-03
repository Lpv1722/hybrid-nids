
import subprocess
import sys
from pathlib import Path

import pandas as pd

from src.detection.anomaly_detector import AnomalyDetector


DATASETS = {
	"benign": {
		"path": "data/testing/benign",
		"label": 0
	},
	"port_scan": {
		"path": "data/testing/portscan",
		"label": 1
	},
	"host_scan": {
		"path": "data/testing/hostscan",
		"label": 1
	},
	"syn_flood": {
		"path": "data/testing/synflood",
		"label": 1
	}
}

OUTPUT_DIR = Path("data/evaluation")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

detector = AnomalyDetector()
datasets = []

for name, settings in DATASETS.items():
	input_dir = Path(settings["path"])

	if not input_dir.exists():
		raise FileNotFoundError(input_dir)

	output_file = OUTPUT_DIR / f"{name}_flows.csv"

	print(f"\nProcessing {name}...", flush=True)

	subprocess.run(
		[
			sys.executable,
			"-m",
			"src.processing.flow_extractor",
			"--input",
			str(input_dir),
			"--output",
			str(output_file)
		],
		check=True
	)

	df = pd.read_csv(output_file)

	if df.empty:
		raise ValueError(f"No flows extracted from {name}")

	results = detector.detect(df)

	results["label"] = settings["label"]
	results["attack_type"] = name

	datasets.append(results)

	print(f"Extracted {len(results)} flows")

evaluation_df = pd.concat(datasets, ignore_index=True)

output_path = OUTPUT_DIR / "evaluation.csv"
evaluation_df.to_csv(output_path, index=False)

print("\nDataset preparation completed!")
print(f"Total flows: {len(evaluation_df)}")
print(f"Normal-labeled flows: {(evaluation_df['label'] == 0).sum()}")
print(f"Attack-labeled flows: {(evaluation_df['label'] == 1).sum()}")
print(f"Saved to: {output_path}")
