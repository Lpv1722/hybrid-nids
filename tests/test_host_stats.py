
import unittest

from scapy.all import IP, TCP

from src.processing.flow_manager import FlowManager


class TestHostStats(unittest.TestCase):

	def test_successful_and_incomplete_connections(self):
		manager = FlowManager()

		packets = [
			IP(
				src="192.168.1.10",
				dst="192.168.1.20"
			) / TCP(sport=12345, dport=80, flags="S"),

			IP(
				src="192.168.1.20",
				dst="192.168.1.10"
			) / TCP(sport=80, dport=12345, flags="SA"),

			IP(
				src="192.168.1.10",
				dst="192.168.1.20"
			) / TCP(sport=12345, dport=80, flags="A")
		]

		for i, packet in enumerate(packets):
			packet.time = 1200 + i
			manager.process_packet(packet)

		for i, port in enumerate(range(100, 109)):
			packet = (
				IP(
					src="192.168.1.10",
					dst="192.168.1.20"
				) /
				TCP(
					sport=12345,
					dport=port,
					flags="S"
				)
			)

			packet.time = 1203 + i
			manager.process_packet(packet)

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 10)

		for flow in flows:
			self.assertEqual(
				flow["successful_connections"], 1
			)
			self.assertEqual(
				flow["failed_connections"], 9
			)
			self.assertAlmostEqual(
				flow["failed_connection_ratio"], 0.9
			)


if __name__ == "__main__":
	unittest.main()
