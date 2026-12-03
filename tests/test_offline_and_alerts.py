import tempfile
import unittest
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.utils import wrpcap

from src.detection.anomaly_detector import FEATURES
from src.processing.flow_extractor import extract_pcap
from src.processing.flow_manager import FlowManager
from src.reporting.alert_manager import AlertManager


class TestOfflineAndAlerts(unittest.TestCase):

	def test_tumbling_windows_removed(self):
		manager = FlowManager()
		self.assertFalse(hasattr(manager, "host_stats"))

	def test_alert_manager_sliding_cooldown(self):
		alerts = AlertManager(window_size=60)

		alert1 = {
			"src_ip": "192.168.1.10",
			"rule_alert": "Possible Port Scan",
			"timestamp": 100
		}
		alert2 = {
			"src_ip": "192.168.1.10",
			"rule_alert": "Possible Port Scan",
			"timestamp": 120
		}
		alert3 = {
			"src_ip": "192.168.1.10",
			"rule_alert": "Possible Port Scan",
			"timestamp": 161
		}

		self.assertTrue(alerts.should_alert(alert1))
		self.assertFalse(alerts.should_alert(alert2))
		self.assertTrue(alerts.should_alert(alert3))

		alerts.cleanup(230)
		self.assertEqual(len(alerts.last_alerts), 0)

	def test_offline_pcap_sliding_window_detection(self):
		packets = []

		for port in range(1, 61):
			pkt = (
				IP(src="192.168.1.10", dst="192.168.1.20") /
				TCP(sport=40000 + port, dport=port, flags="S")
			)
			pkt.time = 55.0 if port <= 30 else 65.0
			packets.append(pkt)

		with tempfile.TemporaryDirectory() as tmpdir:
			pcap_path = Path(tmpdir) / "cross_window_scan.pcap"
			wrpcap(str(pcap_path), packets)

			flows, rule_alerts = extract_pcap(pcap_path, timeout=60, check_interval=1)

		self.assertEqual(len(flows), 60)
		self.assertEqual(len(rule_alerts), 1)
		self.assertEqual(rule_alerts[0]["src_ip"], "192.168.1.10")
		self.assertEqual(rule_alerts[0]["rule_alert"], "Possible Port Scan")
		self.assertEqual(rule_alerts[0]["unique_dst_ports"], 60)
		self.assertEqual(rule_alerts[0]["syn_only_count"], 60)

		for feature in FEATURES:
			self.assertIn(feature, flows[0])
		self.assertNotIn("_host_stats", flows[0])


if __name__ == "__main__":
	unittest.main()
