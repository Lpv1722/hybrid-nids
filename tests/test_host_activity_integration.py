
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
		self.assertEqual(stats["syn_only_count"], 2)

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


	def test_successful_connection_updates_tracker(self):
		manager = FlowManager(timeout=60)

		packets = [
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "S", 10
			),
			self.make_packet(
				"192.168.1.20", "192.168.1.10",
				443, 50000, "SA", 11
			),
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "A", 12
			)
		]

		for packet in packets:
			manager.process_packet(packet)

		stats = manager.host_activity.get_host_stats(
			"192.168.1.10", 13
		)

		self.assertEqual(stats["connection_attempt_count"], 1)
		self.assertEqual(stats["successful_connections"], 1)
		self.assertEqual(stats["failed_connections"], 0)
		self.assertEqual(stats["failed_connection_ratio"], 0.0)


	def test_handshake_timeout_updates_tracker(self):
		manager = FlowManager(timeout=60)

		manager.process_packet(self.make_packet(
			"192.168.1.10", "192.168.1.20",
			50000, 443, "S", 10
		))

		manager.expire_flows(21)

		stats = manager.host_activity.get_host_stats(
			"192.168.1.10", 21
		)

		self.assertEqual(stats["incomplete_connections"], 1)
		self.assertEqual(stats["failed_connections"], 1)
		self.assertEqual(stats["failed_connection_ratio"], 1.0)

	def test_delayed_handshake_updates_tracker(self):
		manager = FlowManager(timeout=60)

		manager.process_packet(self.make_packet(
			"192.168.1.10", "192.168.1.20",
			50000, 443, "S", 10
		))

		manager.expire_flows(21)

		manager.process_packet(self.make_packet(
			"192.168.1.20", "192.168.1.10",
			443, 50000, "SA", 22
		))

		manager.process_packet(self.make_packet(
			"192.168.1.10", "192.168.1.20",
			50000, 443, "A", 23
		))

		stats = manager.host_activity.get_host_stats(
			"192.168.1.10", 24
		)

		self.assertEqual(stats["successful_connections"], 1)
		self.assertEqual(stats["incomplete_connections"], 0)
		self.assertEqual(stats["failed_connections"], 0)
		self.assertEqual(stats["failed_connection_ratio"], 0.0)


if __name__ == "__main__":
	unittest.main()
