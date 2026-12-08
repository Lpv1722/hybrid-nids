
import argparse
import subprocess
import sys

from src.config import config

def main():
	parser = argparse.ArgumentParser(
		description="Hybrid Network Intrusion Detection System"
	)

	web_cfg = config.get("web", {})

	parser.add_argument(
		"--mode",
		choices=["offline", "live", "web"],
		default="offline"
	)

	parser.add_argument(
		"--interface",
		default=None
	)

	parser.add_argument(
		"--timeout",
		type=int,
		default=config["flow"]["idle_timeout"]
	)

	parser.add_argument(
		"--no-sql",
		action="store_true",
		help="Disable PostgreSQL storage"
	)

	parser.add_argument(
		"--host",
		default=web_cfg.get("host", "127.0.0.1"),
		help="Host address for web dashboard"
	)

	parser.add_argument(
		"--port",
		type=int,
		default=web_cfg.get("port", 5000),
		help="Port for web dashboard"
	)

	parser.add_argument(
		"--debug",
		action="store_true",
		help="Enable Flask debug mode"
	)

	args = parser.parse_args()

	if args.mode == "offline":
		modules = [
			"src.processing.flow_extractor",
			"src.detection.anomaly_detector",
			"src.reporting.report"
		]

		print("Starting offline NIDS...", flush=True)

		for module in modules:
			command = [sys.executable, "-m", module]

			if module == "src.processing.flow_extractor":
				command.extend([
					"--timeout", str(args.timeout),
					"--alerts-output", "data/rule_alerts.csv"
				])

			if args.no_sql and module == "src.detection.anomaly_detector":
				command.append("--no-sql")

			subprocess.run(command, check=True)

		print("\nAnalysis completed!")

	elif args.mode == "live":
		if not args.interface:
			parser.error("--interface is required in live mode")

		print("Starting live NIDS...", flush=True)

		command = [
			sys.executable,
			"-m",
			"src.capture.live_capture",
			"--interface", args.interface,
			"--timeout", str(args.timeout)
		]

		if args.no_sql:
			command.append("--no-sql")

		subprocess.run(command, check=True)

	elif args.mode == "web":
		command = [
			sys.executable,
			"-m",
			"src.web.app",
			"--host", args.host,
			"--port", str(args.port)
		]

		if args.debug:
			command.append("--debug")

		subprocess.run(command, check=True)

if __name__ == "__main__":
	try:
		main()
	except KeyboardInterrupt:
		print("\nNIDS stopped by user.")
