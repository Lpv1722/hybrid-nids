
from collections import Counter, deque


class HostActivityTracker:
	def __init__(self, window_size=60):
		if window_size <= 0:
			raise ValueError("window_size must be positive")

		self.window_size = window_size
		self.events = {}
		self.dst_ips = {}
		self.dst_ports = {}
		self.last_timestamp = None

	def _check_timestamp(self, timestamp):
		if (
			self.last_timestamp is not None
			and timestamp < self.last_timestamp
		):
			raise ValueError("Events must be ordered by timestamp")

		self.last_timestamp = timestamp

	def _expire(self, timestamp):
		cutoff = timestamp - self.window_size

		for host in list(self.events):
			queue = self.events[host]
			ips = self.dst_ips[host]
			ports = self.dst_ports[host]

			while queue and queue[0][0] <= cutoff:
				_, dst_ip, dst_port = queue.popleft()

				ips[dst_ip] -= 1
				ports[dst_port] -= 1

				if ips[dst_ip] == 0:
					del ips[dst_ip]

				if ports[dst_port] == 0:
					del ports[dst_port]

			if not queue:
				del self.events[host]
				del self.dst_ips[host]
				del self.dst_ports[host]

	def add_connection_attempt(
		self,
		src_ip,
		dst_ip,
		dst_port,
		timestamp
	):
		self._check_timestamp(timestamp)
		self._expire(timestamp)

		if src_ip not in self.events:
			self.events[src_ip] = deque()
			self.dst_ips[src_ip] = Counter()
			self.dst_ports[src_ip] = Counter()

		self.events[src_ip].append(
			(timestamp, dst_ip, dst_port)
		)

		self.dst_ips[src_ip][dst_ip] += 1
		self.dst_ports[src_ip][dst_port] += 1

	def get_host_stats(self, src_ip, timestamp):
		self._check_timestamp(timestamp)
		self._expire(timestamp)

		if src_ip not in self.events:
			return {
				"connection_attempt_count": 0,
				"unique_dst_ips": 0,
				"unique_dst_ports": 0
			}

		return {
			"connection_attempt_count": len(
				self.events[src_ip]
			),
			"unique_dst_ips": len(
				self.dst_ips[src_ip]
			),
			"unique_dst_ports": len(
				self.dst_ports[src_ip]
			)
		}
