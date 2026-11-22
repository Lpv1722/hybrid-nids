import logging

from pathlib import Path
from logging.handlers import RotatingFileHandler
from src.config import config


LOG_PATH = Path(config["logging"]["path"])


def setup_logger():
	LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

	logger = logging.getLogger("nids")
	logger.setLevel(logging.INFO)
	logger.propagate = False

	if not logger.handlers:
		handler = RotatingFileHandler(
			LOG_PATH,
			maxBytes=config["logging"]["max_bytes"],
			backupCount=config["logging"]["backup_count"],
			encoding="utf-8"
		)

		formatter = logging.Formatter(
			"%(asctime)s | %(message)s",
			datefmt="%Y-%m-%d %H:%M:%S"
		)

		handler.setFormatter(formatter)
		logger.addHandler(handler)

	return logger
