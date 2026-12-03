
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
from src.database.database import (
	create_analysis_run,
	save_live_alert,
	save_host_alert,
	get_connection
)


def format_rule_alert(alert):
	rule = alert["rule_alert"]
	source = alert["detection_source"]

	message = (
		f"[ALERT] {rule}\n"
		f"  Source IP: {alert['src_ip']}\n"
		f"  Unique destination ports: {alert['unique_dst_ports']}\n"
		f"  Unique destination IPs: {alert['unique_dst_ips']}\n"
		f"  SYN packets: {alert['syn_only_count']}\n"
		f"  Failed ratio: {alert['failed_connection_ratio']:.2f}\n"
		f"  Detection source: {source}"
	)

	log_message = (
		f"{rule} | "
		f"Source: {alert['src_ip']} | "
		f"Ports: {alert['unique_dst_ports']} | "
		f"IPs: {alert['unique_dst_ips']} | "
		f"SYN: {alert['syn_only_count']} | "
		f"Failed ratio: {alert['failed_connection_ratio']:.2f} | "
		f"Detection: {source}"
	)

	return message, log_message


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

	manager = FlowManager(timeout=args.timeout)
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

	def process_rule_alerts(alerts):
		nonlocal db_available, next_db_retry

		for alert in alerts:
			if not alert_manager.should_alert(alert):
				continue

			message, log_message = format_rule_alert(alert)

			print(message, flush=True)
			logger.info(log_message)

			if db_available:
				try:
					save_host_alert(alert)
				except psycopg.Error as e:
					db_available = False
					next_db_retry = time.monotonic() + config["database"]["retry_interval"]
					logger.error(f"Database error: {e}")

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

			if rule:
				message, log_message = format_rule_alert(flow)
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

			rule_alerts = manager.evaluate_rules(now)
			process_rule_alerts(rule_alerts)

			completed_flows = manager.expire_flows(now)

			process_flows(completed_flows)

			alert_manager.cleanup(now)

	except KeyboardInterrupt:
		print("\nStopping live NIDS...")

	finally:
		final_time = time.time()
		process_rule_alerts(manager.evaluate_rules(final_time))
		process_flows(manager.flush_flows())
		print("Live NIDS stopped.")


if __name__ == "__main__":
	main()
