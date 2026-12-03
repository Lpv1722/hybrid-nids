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


def detect_host_rules(host_activity, current_time):
	alerts = []

	all_stats = host_activity.get_all_host_stats(current_time)

	for src_ip, stats in all_stats.items():
		rule_alert = detect_rules(stats)

		if not rule_alert:
			continue

		alerts.append({
			"src_ip": src_ip,
			"timestamp": current_time,
			"rule_alert": rule_alert,
			"detection_source": "Rule",
			"unique_dst_ports": stats["unique_dst_ports"],
			"unique_dst_ips": stats["unique_dst_ips"],
			"connection_attempt_count": stats["connection_attempt_count"],
			"syn_only_count": stats["syn_only_count"],
			"successful_connections": stats["successful_connections"],
			"rejected_connections": stats["rejected_connections"],
			"incomplete_connections": stats["incomplete_connections"],
			"failed_connections": stats["failed_connections"],
			"failed_connection_ratio": stats["failed_connection_ratio"]
		})

	return alerts
