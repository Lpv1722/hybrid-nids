
import unittest

from scapy.all import IP, TCP

from src.processing.flow_manager import FlowManager


class TestTCPHandshake(unittest.TestCase):

	def make_packet(self, src, dst, sport, dport, flags, timestamp):
		packet = (
			IP(src=src, dst=dst) /
			TCP(sport=sport, dport=dport, flags=flags)
		)

		packet.time = timestamp
		return packet

	def test_successful_handshake(self):
		manager = FlowManager()

		manager.process_packet(self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12345, 80, "S", 1200
		))

		manager.process_packet(self.make_packet(
			"192.168.1.20",
			"192.168.1.10",
			80, 12345, "SA", 1201
		))

		manager.process_packet(self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12345, 80, "A", 1202
		))

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 1)
		self.assertTrue(flows[0]["handshake_completed"])
		self.assertEqual(
			flows[0]["connection_status"], "established"
		)
		self.assertEqual(flows[0]["syn_ack_count"], 1)

	def test_incomplete_connection(self):
		manager = FlowManager()

		manager.process_packet(self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12345, 80, "S", 1200
		))

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 1)
		self.assertEqual(
			flows[0]["connection_status"], "incomplete"
		)
		self.assertFalse(flows[0]["handshake_completed"])

	def test_rejected_connection(self):
		manager = FlowManager()

		manager.process_packet(self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12345, 80, "S", 1200
		))

		manager.process_packet(self.make_packet(
			"192.168.1.20",
			"192.168.1.10",
			80, 12345, "RA", 1201
		))

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 1)
		self.assertEqual(
			flows[0]["connection_status"], "rejected"
		)

	def test_unknown_connection(self):
		manager = FlowManager()

		manager.process_packet(self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			12345, 80, "A", 1200
		))

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 1)
		self.assertEqual(
			flows[0]["connection_status"], "unknown"
		)


if __name__ == "__main__":
	unittest.main()
