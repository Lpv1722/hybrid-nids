import io
import tempfile
import unittest
from pathlib import Path

import pandas as pd
from scapy.layers.inet import IP, TCP
from scapy.utils import wrpcap

from src.web.app import create_app
from src.web.data_service import NIDSDataService
from src.web.live_service import LiveMonitorService


class DummySniffer:
	def __init__(self, iface, prn):
		self.iface = iface
		self.prn = prn
		self.started = False
		self.stopped = False

	def start(self):
		self.started = True

	def stop(self):
		self.stopped = True


class TestWebDashboard(unittest.TestCase):

	def setUp(self):
		self.tmpdir = tempfile.TemporaryDirectory()
		tmp = Path(self.tmpdir.name)

		self.anomalies_path = tmp / "anomalies.csv"
		self.rule_alerts_path = tmp / "rule_alerts.csv"
		self.log_path = tmp / "alerts.log"

		pd.DataFrame([
			{
				"src_ip": "192.168.1.10",
				"dst_ip": "192.168.1.20",
				"src_port": 50001,
				"dst_port": 80,
				"protocol": 6,
				"packet_count": 10,
				"total_bytes": 1200,
				"start_time": 100.0,
				"duration": 1.5,
				"anomaly_score": -0.15,
				"status": "Anomaly",
				"detection_source": "ML + Rule",
				"rule_alert": "Possible Port Scan",
				"connection_status": "incomplete",
				"unique_dst_ports": 80,
				"unique_dst_ips": 1,
				"syn_only_count": 80,
				"failed_connection_ratio": 1.0,
				"pcap_file": "scan.pcap"
			},
			{
				"src_ip": "192.168.1.30",
				"dst_ip": "8.8.8.8",
				"src_port": 54321,
				"dst_port": 53,
				"protocol": 17,
				"packet_count": 2,
				"total_bytes": 160,
				"start_time": 160.0,
				"duration": 0.05,
				"anomaly_score": 0.18,
				"status": "Normal",
				"detection_source": "None",
				"rule_alert": "",
				"connection_status": "not_tcp",
				"unique_dst_ports": 0,
				"unique_dst_ips": 0,
				"syn_only_count": 0,
				"failed_connection_ratio": 0.0,
				"pcap_file": "scan.pcap"
			}
		]).to_csv(self.anomalies_path, index=False)

		pd.DataFrame([
			{
				"pcap_file": "scan.pcap",
				"timestamp": 75.0,
				"src_ip": "192.168.1.10",
				"rule_alert": "Possible Port Scan",
				"detection_source": "Rule",
				"unique_dst_ports": 80,
				"unique_dst_ips": 1,
				"connection_attempt_count": 80,
				"syn_only_count": 80,
				"successful_connections": 0,
				"rejected_connections": 0,
				"incomplete_connections": 80,
				"failed_connections": 80,
				"failed_connection_ratio": 1.0
			}
		]).to_csv(self.rule_alerts_path, index=False)

		self.log_path.write_text(
			"2026-12-07 08:00:00 | Possible Port Scan | Source: 192.168.1.10\n"
			"2026-12-07 08:01:00 | ML Anomaly | Source: 192.168.1.10\n",
			encoding="utf-8"
		)

		service = NIDSDataService(
			anomalies_path=self.anomalies_path,
			rule_alerts_path=self.rule_alerts_path,
			log_path=self.log_path
		)
		self.created_sniffers = []

		def sniffer_factory(iface, prn):
			sniffer = DummySniffer(iface, prn)
			self.created_sniffers.append(sniffer)
			return sniffer

		self.live_service = LiveMonitorService(
			sniffer_factory=sniffer_factory,
			enable_logging=False
		)
		self.app = create_app(
			data_service=service,
			live_service=self.live_service
		)
		self.client = self.app.test_client()

	def tearDown(self):
		self.live_service.stop()
		self.tmpdir.cleanup()

	def test_index_renders(self):
		res = self.client.get("/")
		self.assertEqual(res.status_code, 200)
		self.assertIn(b"Hybrid NIDS", res.data)

	def test_health_and_config(self):
		health = self.client.get("/api/health").get_json()
		self.assertEqual(health["status"], "ok")
		self.assertTrue(health["csv_available"])
		self.assertTrue(health["model_available"])

		cfg = self.client.get("/api/config").get_json()
		self.assertIn("rules", cfg)
		self.assertIn("flow", cfg)
		self.assertIn("web", cfg)

	def test_summary_endpoint(self):
		res = self.client.get("/api/summary?source=csv")
		self.assertEqual(res.status_code, 200)
		data = res.get_json()

		self.assertEqual(data["total_flows"], 2)
		self.assertEqual(data["anomalous_flows"], 1)
		self.assertEqual(data["normal_flows"], 1)
		self.assertEqual(data["anomaly_rate"], 50.0)
		self.assertEqual(data["rule_alert_count"], 1)
		self.assertEqual(data["detection_breakdown"]["ML + Rule"], 1)
		self.assertEqual(data["connection_status_breakdown"]["incomplete"], 1)
		self.assertEqual(len(data["scatter_points"]), 2)
		self.assertGreater(len(data["timeline"]), 0)

	def test_flows_filtering_and_search(self):
		res = self.client.get("/api/flows?source=csv&status=Anomaly&search=192.168.1.10")
		self.assertEqual(res.status_code, 200)
		data = res.get_json()

		self.assertEqual(data["total"], 1)
		self.assertEqual(data["items"][0]["rule_alert"], "Possible Port Scan")

		res_normal = self.client.get("/api/flows?source=csv&status=Normal")
		self.assertEqual(res_normal.get_json()["total"], 1)

	def test_alerts_and_logs(self):
		alerts = self.client.get("/api/alerts?source=csv").get_json()
		self.assertEqual(alerts["count"], 1)
		self.assertEqual(alerts["items"][0]["rule_alert"], "Possible Port Scan")

		logs = self.client.get("/api/logs?limit=10").get_json()
		self.assertEqual(logs["count"], 2)
		self.assertIn("ML Anomaly", logs["lines"][0])

	def test_analyze_uploaded_pcap(self):
		packets = []
		for port in range(1, 61):
			pkt = (
				IP(src="10.0.0.5", dst="10.0.0.10") /
				TCP(sport=45000 + port, dport=port, flags="S")
			)
			pkt.time = 55.0 if port <= 30 else 65.0
			packets.append(pkt)

		pcap_path = Path(self.tmpdir.name) / "upload_scan.pcap"
		wrpcap(str(pcap_path), packets)

		with open(pcap_path, "rb") as f:
			res = self.client.post(
				"/api/analyze",
				data={
					"file": (io.BytesIO(f.read()), "upload_scan.pcap"),
					"save_to_db": "true"
				},
				content_type="multipart/form-data"
			)

		self.assertEqual(res.status_code, 200)
		payload = res.get_json()
		self.assertEqual(payload["filename"], "upload_scan.pcap")
		self.assertFalse(payload["saved_to_db"])
		self.assertIn("offline", payload["db_error"].lower())
		self.assertEqual(payload["summary"]["total_flows"], 60)
		self.assertEqual(len(payload["rule_alerts"]), 1)
		self.assertEqual(payload["rule_alerts"][0]["rule_alert"], "Possible Port Scan")

	def test_analyze_rejects_invalid_extension(self):
		res = self.client.post(
			"/api/analyze",
			data={"file": (io.BytesIO(b"not a pcap"), "notes.txt")},
			content_type="multipart/form-data"
		)
		self.assertEqual(res.status_code, 400)
		self.assertIn("Unsupported file type", res.get_json()["error"])

	def test_live_monitor_lifecycle_and_detection(self):
		ifaces_res = self.client.get("/api/live/interfaces")
		self.assertEqual(ifaces_res.status_code, 200)
		self.assertIn("interfaces", ifaces_res.get_json())

		start_res = self.client.post(
			"/api/live/start",
			json={"interface": "lo", "timeout": 60, "use_sql": False}
		)
		self.assertEqual(start_res.status_code, 200)
		self.assertTrue(start_res.get_json()["running"])
		self.assertEqual(len(self.created_sniffers), 1)
		sniffer = self.created_sniffers[0]
		self.assertTrue(sniffer.started)

		# Inject a 60-port SYN scan through the live sniffer callback
		for port in range(1, 61):
			pkt = (
				IP(src="10.0.0.77", dst="10.0.0.1") /
				TCP(sport=42000 + port, dport=port, flags="S")
			)
			pkt.time = 1000.0
			sniffer.prn(pkt)

		# Step monitor after handshake timeout (10s)
		self.live_service.step(now=1012.0)

		status = self.client.get("/api/live/status").get_json()
		self.assertEqual(status["packets_captured"], 60)
		self.assertEqual(status["rule_alerts_count"], 1)
		self.assertEqual(
			status["recent_alerts"][0]["rule_alert"],
			"Possible Port Scan"
		)
		self.assertEqual(status["active_hosts"][0]["src_ip"], "10.0.0.77")
		self.assertEqual(status["active_hosts"][0]["unique_dst_ports"], 60)

		stop_res = self.client.post("/api/live/stop")
		self.assertEqual(stop_res.status_code, 200)
		stopped_status = stop_res.get_json()
		self.assertFalse(stopped_status["running"])
		self.assertTrue(sniffer.stopped)
		self.assertEqual(stopped_status["completed_flows_count"], 60)

		clear_res = self.client.post("/api/live/clear")
		self.assertEqual(clear_res.status_code, 200)
		self.assertEqual(clear_res.get_json()["packets_captured"], 0)

	def test_auto_source_prefers_postgres_when_available(self):
		service = self.app.extensions["nids_service"]
		pg_df = pd.DataFrame([
			{
				"id": 1,
				"run_id": 7,
				"run_mode": "offline",
				"run_started_label": "12-07 10:00",
				"src_ip": "10.10.10.10",
				"dst_ip": "10.10.10.20",
				"src_port": 55555,
				"dst_port": 443,
				"protocol": 6,
				"packet_count": 5,
				"total_bytes": 500,
				"duration": 0.5,
				"anomaly_score": -0.1,
				"status": "Anomaly",
				"detection_source": "ML",
				"rule_alert": "",
				"start_time": 1700000000.0
			},
			{
				"id": 2,
				"run_id": 8,
				"run_mode": "live",
				"run_started_label": "12-08 11:00",
				"src_ip": "10.10.10.11",
				"dst_ip": "10.10.10.20",
				"src_port": 55556,
				"dst_port": 80,
				"protocol": 6,
				"packet_count": 3,
				"total_bytes": 300,
				"duration": 0.2,
				"anomaly_score": 0.15,
				"status": "Normal",
				"detection_source": "None",
				"rule_alert": "",
				"start_time": 1700090000.0
			}
		])
		service._load_postgres_flows = lambda run_id=None: pg_df
		service._get_postgres_alerts = lambda run_id=None: []
		service.is_db_available = lambda: True

		summary = self.client.get("/api/summary?source=auto").get_json()
		self.assertEqual(summary["source_used"], "postgres")
		self.assertEqual(summary["total_flows"], 2)
		self.assertEqual(summary["timeline_mode"], "runs")
		self.assertEqual(len(summary["timeline"]), 2)
		self.assertEqual(summary["timeline"][0]["label"], "Run #7")
		self.assertEqual(summary["top_anomalous_sources"][0]["ip"], "10.10.10.10")

	def test_database_management_endpoints(self):
		service = self.app.extensions["nids_service"]

		stats = self.client.get("/api/db/stats").get_json()
		self.assertIn("connected", stats)
		self.assertEqual(stats["database"], "nids_db")

		# Invalid action returns 400
		bad = self.client.post("/api/db/restart")
		self.assertEqual(bad.status_code, 400)

		# Mocked delete & clear succeed cleanly
		service.delete_run = lambda rid: {
			"deleted_run_id": rid,
			"deleted_runs": 1,
			"deleted_flows": 10,
			"deleted_alerts": 2
		}
		service.clear_database = lambda: {"cleared": True}

		del_res = self.client.delete("/api/runs/7")
		self.assertEqual(del_res.status_code, 200)
		self.assertEqual(del_res.get_json()["deleted_flows"], 10)

		clr_res = self.client.post("/api/db/clear")
		self.assertEqual(clr_res.status_code, 200)
		self.assertTrue(clr_res.get_json()["cleared"])


if __name__ == "__main__":
	unittest.main()
