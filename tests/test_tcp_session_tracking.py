
import unittest

from scapy.layers.inet import IP, TCP

from src.processing.flow_manager import FlowManager


class TestTCPSessionTracking(unittest.TestCase):

	def make_packet(
		self,
		src,
		dst,
		sport,
		dport,
		flags,
		timestamp,
		seq=0,
		ack=0
	):
		packet = (
			IP(src=src, dst=dst) /
			TCP(
				sport=sport,
				dport=dport,
				flags=flags,
				seq=seq,
				ack=ack
			)
		)

		packet.time = timestamp
		return packet

	def test_syn_retransmission(self):
		manager = FlowManager(timeout=60)

		for timestamp in (10, 11, 12):
			packet = self.make_packet(
				"192.168.1.10",
				"192.168.1.20",
				50000,
				443,
				"S",
				timestamp,
				seq=1000
			)

			manager.process_packet(packet)

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 1)
		self.assertEqual(flows[0]["packet_count"], 3)
		self.assertEqual(flows[0]["syn_count"], 3)

	def test_new_connection_after_handshake(self):
		manager = FlowManager(timeout=60)

		packets = [
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "S", 10, seq=1000
			),
			self.make_packet(
				"192.168.1.20", "192.168.1.10",
				443, 50000, "SA", 11,
				seq=2000, ack=1001
			),
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "A", 12,
				seq=1001, ack=2001
			),
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "S", 20, seq=3000
			)
		]

		for packet in packets:
			manager.process_packet(packet)

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 2)

		self.assertEqual(flows[0]["packet_count"], 3)
		self.assertEqual(
			flows[0]["connection_status"],
			"established"
		)

		self.assertEqual(flows[1]["packet_count"], 1)
		self.assertEqual(flows[1]["syn_count"], 1)
		self.assertFalse(flows[1]["handshake_completed"])

	def test_new_connection_after_rst(self):
		manager = FlowManager(timeout=60)

		packets = [
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "S", 10, seq=1000
			),
			self.make_packet(
				"192.168.1.20", "192.168.1.10",
				443, 50000, "RA", 11,
				seq=2000, ack=1001
			),
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "S", 12, seq=3000
			)
		]

		for packet in packets:
			manager.process_packet(packet)

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 2)

		self.assertEqual(
			flows[0]["connection_status"],
			"rejected"
		)
		self.assertEqual(flows[0]["packet_count"], 2)

		self.assertEqual(flows[1]["packet_count"], 1)
		self.assertEqual(flows[1]["syn_count"], 1)

	def test_syn_after_unknown_connection(self):
		manager = FlowManager(timeout=60)

		manager.process_packet(self.make_packet(
			"192.168.1.20", "192.168.1.10",
			443, 50000, "A", 10,
			seq=2000, ack=1000
		))

		manager.process_packet(self.make_packet(
			"192.168.1.10", "192.168.1.20",
			50000, 443, "S", 20, seq=3000
		))

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 2)

		self.assertEqual(
			flows[0]["connection_status"],
			"unknown"
		)
		self.assertFalse(flows[0]["initiator_known"])

		self.assertEqual(flows[1]["packet_count"], 1)
		self.assertTrue(flows[1]["initiator_known"])
		self.assertEqual(
			flows[1]["initiator_ip"],
			"192.168.1.10"
		)

	def test_late_syn_retransmission(self):
		manager = FlowManager(timeout=60)

		packets = [
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "S", 10, seq=1000
			),
			self.make_packet(
				"192.168.1.20", "192.168.1.10",
				443, 50000, "SA", 11,
				seq=2000, ack=1001
			),
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "A", 12,
				seq=1001, ack=2001
			),
			self.make_packet(
				"192.168.1.10", "192.168.1.20",
				50000, 443, "S", 13, seq=1000
			)
		]

		for packet in packets:
			manager.process_packet(packet)

		flows = manager.flush_flows()

		self.assertEqual(len(flows), 1)
		self.assertEqual(flows[0]["packet_count"], 4)


if __name__ == "__main__":
	unittest.main()
