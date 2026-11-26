
import unittest

from src.processing.host_activity_tracker import HostActivityTracker


class TestHostActivityTracker(unittest.TestCase):

	def test_sliding_window(self):
		tracker = HostActivityTracker(window_size=60)

		host = "192.168.1.10"

		for port in range(1, 41):
			tracker.add_connection_attempt(
				host, "192.168.1.20", port, 55
			)

		for port in range(41, 81):
			tracker.add_connection_attempt(
				host, "192.168.1.20", port, 65
			)

		stats = tracker.get_host_stats(host, 70)

		self.assertEqual(
			stats["connection_attempt_count"], 80
		)
		self.assertEqual(
			stats["unique_dst_ports"], 80
		)

		stats = tracker.get_host_stats(host, 116)

		self.assertEqual(
			stats["connection_attempt_count"], 40
		)
		self.assertEqual(
			stats["unique_dst_ports"], 40
		)

	def test_unique_destinations(self):
		tracker = HostActivityTracker(window_size=60)

		tracker.add_connection_attempt(
			"192.168.1.10", "10.0.0.1", 443, 10
		)
		tracker.add_connection_attempt(
			"192.168.1.10", "10.0.0.1", 443, 11
		)

		stats = tracker.get_host_stats("192.168.1.10", 12)

		self.assertEqual(stats["connection_attempt_count"], 2)
		self.assertEqual(stats["unique_dst_ips"], 1)
		self.assertEqual(stats["unique_dst_ports"], 1)


if __name__ == "__main__":
	unittest.main()
