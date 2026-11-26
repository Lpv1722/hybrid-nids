
import unittest

from src.detection.rule_engine import detect_rules


class TestRuleEngine(unittest.TestCase):

	def test_port_scan(self):
		result = detect_rules({
			"unique_dst_ports": 100,
			"unique_dst_ips": 1,
			"syn_only_count": 100,
			"failed_connection_ratio": 0.9
		})

		self.assertEqual(result, "Possible Port Scan")

	def test_host_scan(self):
		result = detect_rules({
			"unique_dst_ports": 1,
			"unique_dst_ips": 30,
			"syn_only_count": 60,
			"failed_connection_ratio": 0.9
		})

		self.assertEqual(result, "Possible Host Scan")

	def test_syn_flood(self):
		result = detect_rules({
			"unique_dst_ports": 1,
			"unique_dst_ips": 1,
			"syn_only_count": 1000,
			"failed_connection_ratio": 1.0
		})

		self.assertEqual(result, "Possible SYN Flood")

	def test_normal_traffic(self):
		result = detect_rules({
			"unique_dst_ports": 3,
			"unique_dst_ips": 2,
			"syn_only_count": 5,
			"failed_connection_ratio": 0.05
		})

		self.assertEqual(result, "")

	def test_many_destination_ips(self):
		result = detect_rules({
			"unique_dst_ports": 1,
			"unique_dst_ips": 50,
			"syn_only_count": 50,
			"failed_connection_ratio": 0.04
		})

		self.assertEqual(result, "")

	def test_many_destination_ports(self):
		result = detect_rules({
			"unique_dst_ports": 100,
			"unique_dst_ips": 1,
			"syn_only_count": 100,
			"failed_connection_ratio": 0.05
		})

		self.assertEqual(result, "")

	def test_legitimate_connection_activity(self):
		result = detect_rules({
			"unique_dst_ports": 1,
			"unique_dst_ips": 1,
			"syn_only_count": 1000,
			"failed_connection_ratio": 0.02
		})

		self.assertEqual(result, "")


if __name__ == "__main__":
	unittest.main()
