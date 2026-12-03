
import unittest

from scapy.all import IP, TCP

from src.processing.flow_manager import FlowManager
from src.detection.rule_engine import detect_rules


class TestDetection(unittest.TestCase):

	def test_host_scan(self):
		manager = FlowManager()

		for i in range(1, 101):
			packet = (
				IP(
					src="192.168.1.10",
					dst=f"192.168.1.{i + 100}"
				) /
				TCP(
					sport=12345,
					dport=80,
					flags="S"
				)
			)

			packet.time = 1200
			manager.process_packet(packet)

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 100)
		self.assertEqual(flows[0]["unique_dst_ips"], 100)
		self.assertEqual(flows[0]["syn_only_count"], 100)
		self.assertEqual(
			detect_rules(flows[0]),
			"Possible Host Scan"
		)

	def test_syn_flood(self):
		manager = FlowManager()

		for i in range(1000):
			packet = (
				IP(
					src="192.168.1.10",
					dst="192.168.1.20"
				) /
				TCP(
					sport=10000 + i,
					dport=80,
					flags="S"
				)
			)

			packet.time = 1200
			manager.process_packet(packet)

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 1000)
		self.assertEqual(flows[0]["unique_dst_ips"], 1)
		self.assertEqual(flows[0]["unique_dst_ports"], 1)
		self.assertEqual(flows[0]["syn_only_count"], 1000)
		self.assertEqual(
			detect_rules(flows[0]),
			"Possible SYN Flood"
		)

	def test_sliding_window_cross_window_port_scan(self):
		manager = FlowManager(timeout=60)

		for port in range(1, 61):
			timestamp = 55 if port <= 30 else 65
			packet = (
				IP(src="192.168.1.10", dst="192.168.1.20") /
				TCP(sport=40000 + port, dport=port, flags="S")
			)
			packet.time = timestamp
			manager.process_packet(packet)

		# Before handshake timeout completes for first batch, no failed connections yet
		self.assertEqual(manager.evaluate_rules(64), [])

		# At t=75, both batches have timed out and are still within 60s sliding window
		alerts = manager.evaluate_rules(75)

		self.assertEqual(len(alerts), 1)
		self.assertEqual(alerts[0]["src_ip"], "192.168.1.10")
		self.assertEqual(alerts[0]["rule_alert"], "Possible Port Scan")
		self.assertEqual(alerts[0]["unique_dst_ports"], 60)
		self.assertEqual(alerts[0]["syn_only_count"], 60)

	def test_sliding_window_syn_flood(self):
		manager = FlowManager(timeout=60)

		for i in range(500):
			packet = (
				IP(src="192.168.1.10", dst="192.168.1.20") /
				TCP(sport=10000 + i, dport=80, flags="S")
			)
			packet.time = 100
			manager.process_packet(packet)

		alerts = manager.evaluate_rules(111)

		self.assertEqual(len(alerts), 1)
		self.assertEqual(alerts[0]["rule_alert"], "Possible SYN Flood")
		self.assertEqual(alerts[0]["syn_only_count"], 500)


if __name__ == "__main__":
	unittest.main()
