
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

	
	def test_connection_status_transition(self):
		tracker = HostActivityTracker(window_size=60)

		attempt_id = tracker.add_connection_attempt(
			"192.168.1.10",
			"192.168.1.20",
			443,
			10
		)

		stats = tracker.get_host_stats("192.168.1.10", 11)

		self.assertEqual(stats["connection_attempt_count"], 1)
		self.assertEqual(stats["failed_connections"], 0)

		tracker.update_connection_status(
			attempt_id, "incomplete"
		)

		stats = tracker.get_host_stats("192.168.1.10", 20)

		self.assertEqual(stats["incomplete_connections"], 1)
		self.assertEqual(stats["failed_connection_ratio"], 1.0)

		tracker.update_connection_status(
			attempt_id, "established"
		)

		stats = tracker.get_host_stats("192.168.1.10", 21)

		self.assertEqual(stats["successful_connections"], 1)
		self.assertEqual(stats["incomplete_connections"], 0)
		self.assertEqual(stats["failed_connections"], 0)
		self.assertEqual(stats["failed_connection_ratio"], 0.0)

	def test_expired_connection_status(self):
		tracker = HostActivityTracker(window_size=60)

		attempt_id = tracker.add_connection_attempt(
			"192.168.1.10",
			"192.168.1.20",
			443,
			10
		)

		tracker.update_connection_status(
			attempt_id, "rejected"
		)

		stats = tracker.get_host_stats("192.168.1.10", 70)

		self.assertEqual(stats["connection_attempt_count"], 0)
		self.assertEqual(stats["failed_connections"], 0)

		self.assertFalse(
			tracker.update_connection_status(
				attempt_id, "established"
			)
		)

	def test_syn_packet_sliding_window(self):
		tracker = HostActivityTracker(window_size=60)
		host = "192.168.1.10"

		for t in (55, 56, 57):
			tracker.add_syn_packet(host, t)

		for t in (65, 66):
			tracker.add_syn_packet(host, t)

		stats = tracker.get_host_stats(host, 70)
		self.assertEqual(stats["syn_only_count"], 5)

		stats = tracker.get_host_stats(host, 118)
		self.assertEqual(stats["syn_only_count"], 2)

		stats = tracker.get_host_stats(host, 126)
		self.assertEqual(stats["syn_only_count"], 0)

	def test_out_of_order_timestamps_do_not_crash(self):
		tracker = HostActivityTracker(window_size=60)
		host = "192.168.1.10"

		tracker.add_syn_packet(host, 100)
		tracker.add_syn_packet(host, 99.5)
		tracker.add_connection_attempt(host, "10.0.0.1", 80, 99.8)

		stats = tracker.get_host_stats(host, 100)
		self.assertEqual(stats["syn_only_count"], 2)
		self.assertEqual(stats["connection_attempt_count"], 1)



if __name__ == "__main__":
	unittest.main()
