from src.config import config


PORT_SCAN_THRESHOLD = config["rules"]["port_scan_threshold"]
HOST_SCAN_THRESHOLD = config["rules"]["host_scan_threshold"]
SYN_THRESHOLD = config["rules"]["syn_threshold"]
HOST_SCAN_MAX_PORTS = config["rules"]["host_scan_max_ports"]
HOST_SCAN_SYN_THRESHOLD = config["rules"]["host_scan_syn_threshold"]
SYN_FLOOD_THRESHOLD = config["rules"]["syn_flood_threshold"]
SYN_FLOOD_FAILED_RATIO = config["rules"]["syn_flood_failed_ratio"]

PORT_SCAN_FAILED_RATIO = config["rules"]["port_scan_failed_ratio"]
HOST_SCAN_FAILED_RATIO = config["rules"]["host_scan_failed_ratio"]


def detect_rules(flow):
	alerts = []

	# Port Scan
	if (
		flow["unique_dst_ports"] >= PORT_SCAN_THRESHOLD
		and flow["syn_only_count"] >= SYN_THRESHOLD
		and flow["failed_connection_ratio"] >= PORT_SCAN_FAILED_RATIO
	):
		alerts.append("Possible Port Scan")

	# Host Scan
	if (
		flow["unique_dst_ips"] >= HOST_SCAN_THRESHOLD
		and flow["syn_only_count"] >= HOST_SCAN_SYN_THRESHOLD
		and flow["unique_dst_ports"] <= HOST_SCAN_MAX_PORTS
		and flow["failed_connection_ratio"] >= HOST_SCAN_FAILED_RATIO
	):
		alerts.append("Possible Host Scan")

	# SYN Flood
	if (
		flow["syn_only_count"] >= SYN_FLOOD_THRESHOLD
		and flow["unique_dst_ips"] == 1
		and flow["unique_dst_ports"] == 1
		and flow["failed_connection_ratio"] >= SYN_FLOOD_FAILED_RATIO
	):
		alerts.append("Possible SYN Flood")

	return ", ".join(alerts)
