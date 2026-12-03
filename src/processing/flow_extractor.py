import argparse
from concurrent.futures import ProcessPoolExecutor
import pandas as pd

from pathlib import Path
from scapy.all import PcapReader
from scapy.layers.inet import IP

from src.config import config
from src.processing.flow_manager import FlowManager
from src.reporting.alert_manager import AlertManager


RULE_ALERT_COLUMNS = [
	"pcap_file",
	"timestamp",
	"src_ip",
	"rule_alert",
	"detection_source",
	"unique_dst_ports",
	"unique_dst_ips",
	"connection_attempt_count",
	"syn_only_count",
	"successful_connections",
	"rejected_connections",
	"incomplete_connections",
	"failed_connections",
	"failed_connection_ratio"
]


def extract_pcap(pcap_file, timeout=None, check_interval=None):
	pcap_path = Path(pcap_file)
	timeout = (
		timeout if timeout is not None
		else config["flow"]["idle_timeout"]
	)
	check_interval = (
		check_interval if check_interval is not None
		else config["capture"]["check_interval"]
	)

	manager = FlowManager(timeout=timeout)
	alert_manager = AlertManager()

	completed_flows = []
	rule_alerts = []
	next_check_time = None
	last_packet_time = None

	def collect_rule_alerts(check_time):
		for alert in manager.evaluate_rules(check_time):
			if alert_manager.should_alert(alert):
				alert["pcap_file"] = pcap_path.name
				rule_alerts.append(alert)

	with PcapReader(str(pcap_path)) as packets:
		for packet in packets:
			if IP not in packet:
				continue

			packet_time = float(packet.time)

			if last_packet_time is None or packet_time > last_packet_time:
				last_packet_time = packet_time

			if next_check_time is None:
				next_check_time = packet_time + check_interval

			while packet_time >= next_check_time:
				collect_rule_alerts(next_check_time)
				completed_flows.extend(manager.expire_flows(next_check_time))
				alert_manager.cleanup(next_check_time)

				if (
					not manager.flows
					and not manager.host_activity.get_active_hosts()
					and packet_time - next_check_time > check_interval
				):
					next_check_time = packet_time + check_interval
					break

				next_check_time += check_interval

			manager.process_packet(packet)

	if last_packet_time is not None:
		collect_rule_alerts(last_packet_time)
		collect_rule_alerts(last_packet_time + manager.handshake_timeout)

	completed_flows.extend(manager.flush_flows())

	for flow in completed_flows:
		flow["pcap_file"] = pcap_path.name

	return completed_flows, rule_alerts


def _extract_worker(args):
	pcap_file, timeout = args
	return pcap_file.name, extract_pcap(pcap_file, timeout=timeout)


def main():
	parser = argparse.ArgumentParser()

	parser.add_argument("--input", default="data/pcaps")
	parser.add_argument("--output", default="data/flows.csv")
	parser.add_argument(
		"--timeout",
		type=int,
		default=config["flow"]["idle_timeout"]
	)
	parser.add_argument("--alerts-output", default=None)
	parser.add_argument("--workers", type=int, default=1)

	args = parser.parse_args()

	pcap_files = sorted(Path(args.input).rglob("*.pcap"))

	if not pcap_files:
		raise FileNotFoundError("No PCAP files found")

	print(f"Found {len(pcap_files)} PCAP files")

	flow_features = []
	all_rule_alerts = []

	if args.workers > 1 and len(pcap_files) > 1:
		work_items = [(pcap_file, args.timeout) for pcap_file in pcap_files]
		with ProcessPoolExecutor(max_workers=args.workers) as executor:
			for name, (completed_flows, rule_alerts) in executor.map(
				_extract_worker, work_items
			):
				print(f"Processed: {name} ({len(completed_flows)} flows)", flush=True)
				flow_features.extend(completed_flows)
				all_rule_alerts.extend(rule_alerts)
	else:
		for pcap_file in pcap_files:
			print(f"Processing: {pcap_file.name}", flush=True)

			completed_flows, rule_alerts = extract_pcap(
				pcap_file,
				timeout=args.timeout
			)

			flow_features.extend(completed_flows)
			all_rule_alerts.extend(rule_alerts)

	if not flow_features:
		raise ValueError("No IPv4 flows extracted")

	df = pd.DataFrame(flow_features)

	output_path = Path(args.output)
	output_path.parent.mkdir(
		parents=True,
		exist_ok=True
	)

	df.to_csv(output_path, index=False)

	print(f"\nTotal flows: {len(df)}")
	print(f"Flows saved to {output_path}")

	alerts_output = args.alerts_output
	if alerts_output is None and args.output == "data/flows.csv":
		alerts_output = "data/rule_alerts.csv"

	if alerts_output is not None:
		alerts_path = Path(alerts_output)
		alerts_path.parent.mkdir(parents=True, exist_ok=True)
		alerts_df = pd.DataFrame(
			all_rule_alerts,
			columns=RULE_ALERT_COLUMNS
		)
		alerts_df.to_csv(alerts_path, index=False)
		print(f"Sliding-window rule alerts: {len(alerts_df)}")
		print(f"Rule alerts saved to {alerts_path}")


if __name__ == "__main__":
	main()
