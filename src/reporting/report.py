from pathlib import Path
import pandas as pd


ALERTS_PATH = Path("data/rule_alerts.csv")


def main():
	df = pd.read_csv("data/anomalies.csv")

	anomalies = df[df["status"] == "Anomaly"]
	normal = df[df["status"] == "Normal"]

	total = len(df)
	anomaly_rate = len(anomalies) / total * 100 if total else 0

	print("\n" + "=" * 60)
	print("           NETWORK ANOMALY DETECTION REPORT")
	print("=" * 60)

	print(f"PCAP files:       {df['pcap_file'].nunique()}")
	print(f"Total flows:      {total}")
	print(f"Normal flows:     {len(normal)}")
	print(f"Anomalous flows:  {len(anomalies)}")
	print(f"Anomaly rate:     {anomaly_rate:.2f}%")

	print("\nDetection statistics:")
	if anomalies.empty:
		print("No anomalies detected")
	else:
		print(anomalies["detection_source"].value_counts().to_string())

	if ALERTS_PATH.exists():
		rule_alerts = pd.read_csv(ALERTS_PATH)
		print(f"\nSliding-window rule alerts: {len(rule_alerts)}")
		if not rule_alerts.empty:
			alert_columns = [
				"pcap_file",
				"src_ip",
				"rule_alert",
				"unique_dst_ports",
				"unique_dst_ips",
				"syn_only_count",
				"failed_connection_ratio"
			]
			print("-" * 60)
			print(
				rule_alerts[alert_columns]
				.head(10)
				.to_string(index=False)
			)

	print("\nTop 10 anomalies:")
	print("-" * 60)

	columns = [
		"src_ip",
		"dst_ip",
		"dst_port",
		"packet_count",
		"total_bytes",
		"anomaly_score",
		"detection_source",
		"rule_alert"
	]

	if anomalies.empty:
		print("No anomalies detected")
	else:
		print(
			anomalies.sort_values("anomaly_score")[columns]
			.head(10)
			.to_string(index=False)
		)

	print("\nResults: data/anomalies.csv")
	print("=" * 60)


if __name__ == "__main__":
	main()
