
import argparse
import time
import pandas as pd
import psycopg
from src.config import config

from scapy.all import sniff

from src.processing.flow_manager import FlowManager
from src.detection.anomaly_detector import AnomalyDetector
from src.reporting.alert_manager import AlertManager
from src.reporting.alert_logger import setup_logger
from src.database.database import create_analysis_run, save_live_alert, get_connection

def main():
	parser = argparse.ArgumentParser()

	parser.add_argument("--interface", required=True)
	parser.add_argument("--timeout", type=int, default=config["flow"]["idle_timeout"])

	parser.add_argument(
		"--no-sql",
		action="store_true",
		help="Disable PostgreSQL storage"
	)

	args = parser.parse_args()

	manager = FlowManager()
	detector = AnomalyDetector()
	alert_manager = AlertManager()
	logger = setup_logger()

	run_id = None
	db_available = False
	next_db_retry = 0
	db_warning_shown = False
	
	def reconnect_database():
		nonlocal run_id, db_available, next_db_retry, db_warning_shown

		if args.no_sql:
			return

		if time.monotonic() < next_db_retry:
			return

		retry_interval = config["database"]["retry_interval"]

		try:
			if run_id is None:
				run_id = create_analysis_run("live")
			else:
				with get_connection() as conn:
					conn.execute("SELECT 1")

			if not db_available:
				print("[INFO] PostgreSQL connected", flush=True)
				logger.info("PostgreSQL connected")

			db_available = True

		except psycopg.Error as e:
			if db_available:
				print("[WARNING] PostgreSQL connection lost", flush=True)

			db_available = False

			logger.warning(f"Database unavailable: {e}")

			print(
				f"[WARNING] PostgreSQL unavailable. "
				f"Retrying in {retry_interval} seconds...",
				flush=True
			)

			if not db_warning_shown:
				print(
					"[INFO] Use --no-sql to disable PostgreSQL storage.",
					flush=True
				)
				db_warning_shown = True

		finally:
			next_db_retry = time.monotonic() + retry_interval

	if args.no_sql:
		print("[INFO] PostgreSQL storage disabled", flush=True)

	reconnect_database()
	def process_packet(packet):
		manager.process_packet(packet)

	def process_flows(flows):
		nonlocal db_available, next_db_retry
		if not flows:
			return

		df = pd.DataFrame(flows)
		results = detector.detect(df)

		for _, flow in results.iterrows():
			if flow["status"] != "Anomaly":
				continue

			if not alert_manager.should_alert(flow):
				continue

			rule = flow["rule_alert"]
			source = flow["detection_source"]

			if rule:
				message = (
					f"[ALERT] {rule}\n"
					f"  Source IP: {flow['src_ip']}\n"
					f"  Unique destination ports: {flow['unique_dst_ports']}\n"
					f"  Detection source: {source}"
				)

				log_message = (
					f"{rule} | "
					f"Source: {flow['src_ip']} | "
					f"Ports: {flow['unique_dst_ports']} | "
					f"Detection: {source}"
				)

			else:
				message = (
					f"[ML ALERT] "
					f"{flow['src_ip']}:{flow['src_port']} -> "
					f"{flow['dst_ip']}:{flow['dst_port']} | "
					f"Score: {flow['anomaly_score']:.4f}"
				)

				log_message = (
					f"ML Anomaly | "
					f"Source: {flow['src_ip']} | "
					f"Destination: {flow['dst_ip']} | "
					f"Score: {flow['anomaly_score']:.4f}"
				)

			print(message, flush=True)
			logger.info(log_message)
			if db_available:
				try:
					save_live_alert(flow, run_id)
				except psycopg.Error as e:
					db_available = False
					next_db_retry = time.monotonic() + config["database"]["retry_interval"]
					logger.error(f"Database error: {e}")

	print(f"Starting live NIDS on {args.interface}...")

	try:
		while True:
			reconnect_database()
			sniff(
				iface=args.interface,
				prn=process_packet,
				store=False,
				timeout=config["capture"]["check_interval"],
				chainCC=True
			)

			now = time.time()

			completed_flows = manager.expire_flows(now)

			process_flows(completed_flows)

			alert_manager.cleanup(now)

	except KeyboardInterrupt:
		print("\nStopping live NIDS...")

	finally:
		process_flows(manager.flush_flows())
		print("Live NIDS stopped.")


if __name__ == "__main__":
	main()
