
import unittest

from scapy.all import IP, TCP

from src.processing.flow_manager import FlowManager


class TestLiveHostStats(unittest.TestCase):

	def make_packet(self, src, dst, sport, dport, flags, timestamp):
		packet = (
			IP(src=src, dst=dst) /
			TCP(sport=sport, dport=dport, flags=flags)
		)

		packet.time = timestamp
		return packet

	def test_flow_expiration(self):
		manager = FlowManager(timeout=60)

		packet1 = self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12345, 80, "S", 10
		)

		packet2 = self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12346, 81, "S", 50
		)

		manager.process_packet(packet1)
		manager.process_packet(packet2)

		flows = manager.expire_flows(71)

		self.assertEqual(len(flows), 1)
		self.assertEqual(flows[0]["connection_status"], "incomplete")
		self.assertEqual(flows[0]["failed_connections"], 2)
		self.assertEqual(flows[0]["failed_connection_ratio"], 1.0)

		flows = manager.expire_flows(111)

		self.assertEqual(len(flows), 1)
		self.assertEqual(flows[0]["connection_status"], "incomplete")
		self.assertEqual(flows[0]["failed_connections"], 2)
		self.assertEqual(flows[0]["failed_connection_ratio"], 1.0)

	def test_delayed_handshake(self):
		manager = FlowManager(timeout=60)

		manager.process_packet(self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12345, 80, "S", 10
		))

		manager.expire_flows(21)

		stats = manager.host_activity.get_host_stats("192.168.1.10", 21)

		self.assertEqual(stats["incomplete_connections"], 1)

		manager.process_packet(self.make_packet(
			"192.168.1.20",
			"192.168.1.10",
			80, 12345, "SA", 22
		))

		manager.process_packet(self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12345, 80, "A", 23
		))

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 1)
		self.assertEqual(flows[0]["successful_connections"], 1)
		self.assertEqual(flows[0]["incomplete_connections"], 0)
		self.assertEqual(flows[0]["failed_connections"], 0)
		self.assertEqual(flows[0]["failed_connection_ratio"], 0)

	def test_delayed_rejection(self):
		manager = FlowManager(timeout=60)

		manager.process_packet(self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12345, 80, "S", 10
		))

		manager.expire_flows(21)

		manager.process_packet(self.make_packet(
			"192.168.1.20",
			"192.168.1.10",
			80, 12345, "RA", 25
		))

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 1)
		self.assertEqual(
			flows[0]["connection_status"], "rejected"
		)
		self.assertEqual(flows[0]["successful_connections"], 0)
		self.assertEqual(flows[0]["incomplete_connections"], 0)
		self.assertEqual(flows[0]["rejected_connections"], 1)
		self.assertEqual(flows[0]["failed_connections"], 1)
		self.assertEqual(flows[0]["failed_connection_ratio"], 1.0)


if __name__ == "__main__":
	unittest.main()
