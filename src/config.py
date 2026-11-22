import yaml
from pathlib import Path


CONFIG_PATH = Path(__file__).resolve().parents[1] / "config.yaml"

with open(CONFIG_PATH, encoding="utf-8") as file:
	config = yaml.safe_load(file)
