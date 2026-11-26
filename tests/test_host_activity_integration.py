
import unittest

from scapy.layers.inet import IP, TCP

from src.processing.flow_manager import FlowManager


class TestHostActivityIntegration(unittest.TestCase):

	def make_packet(
		self,
		src,
		dst,
		sport,
		dport,
		flags,
		timestamp
	):
		packet = (
			IP(src=src, dst=dst) /
			TCP(sport=sport, dport=dport, flags=flags)
		)

		packet.time = timestamp
		return packet

	def test_syn_retransmission(self):
		manager = FlowManager(timeout=60)

		first_syn = self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			50000,
			443,
			"S",
			10
		)

		retransmission = self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			50000,
			443,
			"S",
			11
		)

		manager.process_packet(first_syn)
		manager.process_packet(retransmission)

		stats = manager.host_activity.get_host_stats(
			"192.168.1.10", 12
		)

		self.assertEqual(
			stats["connection_attempt_count"], 1
		)
		self.assertEqual(stats["unique_dst_ports"], 1)

	def test_cross_window_scan(self):
		manager = FlowManager(timeout=60)

		for port in range(1, 81):
			timestamp = 55 if port <= 40 else 65

			packet = self.make_packet(
				"192.168.1.10",
				"192.168.1.20",
				50000 + port,
				port,
				"S",
				timestamp
			)

			manager.process_packet(packet)

		stats = manager.host_activity.get_host_stats(
			"192.168.1.10", 70
		)

		self.assertEqual(
			stats["connection_attempt_count"], 80
		)
		self.assertEqual(
			stats["unique_dst_ports"], 80
		)

		stats = manager.host_activity.get_host_stats(
			"192.168.1.10", 116
		)

		self.assertEqual(
			stats["connection_attempt_count"], 40
		)

	def test_syn_ack_not_new_attempt(self):
		manager = FlowManager(timeout=60)

		packet = self.make_packet(
			"192.168.1.20",
			"192.168.1.10",
			443,
			50000,
			"SA",
			10
		)

		manager.process_packet(packet)

		stats = manager.host_activity.get_host_stats(
			"192.168.1.20", 11
		)

		self.assertEqual(
			stats["connection_attempt_count"], 0
		)


if __name__ == "__main__":
	unittest.main()
