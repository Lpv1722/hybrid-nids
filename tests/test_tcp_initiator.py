
import unittest

from scapy.layers.inet import IP, TCP

from src.processing.flow_manager import FlowManager


class TestTCPInitiator(unittest.TestCase):

	def make_packet(self, src, dst, sport, dport, flags, timestamp):
		packet = (
			IP(src=src, dst=dst) /
			TCP(sport=sport, dport=dport, flags=flags)
		)

		packet.time = timestamp
		return packet

	def test_initial_syn(self):
		manager = FlowManager()

		packet = self.make_packet(
			"192.168.1.10",
			"192.168.1.20",
			50000, 443, "S", 10
		)

		manager.process_packet(packet)
		flow = next(iter(manager.flows.values()))

		self.assertTrue(flow["initiator_known"])
		self.assertEqual(flow["initiator_ip"], "192.168.1.10")
		self.assertEqual(flow["initiator_port"], 50000)

	def test_syn_ack_without_initial_syn(self):
		manager = FlowManager()

		packet = self.make_packet(
			"192.168.1.20",
			"192.168.1.10",
			443, 50000, "SA", 10
		)

		manager.process_packet(packet)
		flow = next(iter(manager.flows.values()))

		self.assertFalse(flow["initiator_known"])
		self.assertIsNone(flow["initiator_ip"])

	def test_ack_without_initial_syn(self):
		manager = FlowManager()

		packet = self.make_packet(
			"192.168.1.20",
			"192.168.1.10",
			443, 50000, "A", 10
		)

		manager.process_packet(packet)
		flow = next(iter(manager.flows.values()))

		self.assertFalse(flow["initiator_known"])
		self.assertIsNone(flow["initiator_ip"])

	def test_syn_retransmission(self):
		manager = FlowManager()

		for timestamp in (10, 11, 12):
			packet = self.make_packet(
				"192.168.1.10",
				"192.168.1.20",
				50000, 443, "S", timestamp
			)
			manager.process_packet(packet)

		flow = next(iter(manager.flows.values()))

		self.assertEqual(flow["initiator_ip"], "192.168.1.10")
		self.assertEqual(flow["initiator_port"], 50000)
		self.assertTrue(flow["initiator_known"])


if __name__ == "__main__":
	unittest.main()
