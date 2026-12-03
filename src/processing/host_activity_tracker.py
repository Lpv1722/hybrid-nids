from itertools import count
from collections import Counter, deque


class HostActivityTracker:
	def __init__(self, window_size=60):
		if window_size <= 0:
			raise ValueError("window_size must be positive")

		self.window_size = window_size
		self.events = {}
		self.dst_ips = {}
		self.dst_ports = {}
		self.status_counts = {}
		self.last_timestamp = None
		self.attempt_ids = count(1)
		self.attempts = {}
		self.syn_events = {}

	def _advance_time(self, timestamp):
		if (
			self.last_timestamp is None
			or timestamp > self.last_timestamp
		):
			self.last_timestamp = timestamp

		return self.last_timestamp

	def _insert_ordered(self, queue, item, key=None):
		if not queue:
			queue.append(item)
			return

		item_key = key(item) if key else item
		last_key = key(queue[-1]) if key else queue[-1]

		if item_key >= last_key:
			queue.append(item)
			return

		temp = []

		while queue:
			tail = queue[-1]
			tail_key = key(tail) if key else tail

			if tail_key <= item_key:
				break

			temp.append(queue.pop())

		queue.append(item)

		while temp:
			queue.append(temp.pop())

	def _expire(self, timestamp):
		cutoff = timestamp - self.window_size

		for host in list(self.events):
			queue = self.events[host]
			ips = self.dst_ips[host]
			ports = self.dst_ports[host]
			statuses = self.status_counts[host]

			while queue and queue[0][0] <= cutoff:
				_, dst_ip, dst_port, attempt_id = queue.popleft()

				attempt = self.attempts.pop(attempt_id, None)

				if attempt is not None:
					statuses[attempt["status"]] -= 1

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
				del self.status_counts[host]

		for host in list(self.syn_events):
			queue = self.syn_events[host]

			while queue and queue[0] <= cutoff:
				queue.popleft()

			if not queue:
				del self.syn_events[host]

	def add_syn_packet(self, src_ip, timestamp):
		effective_time = self._advance_time(timestamp)
		self._expire(effective_time)

		if timestamp <= effective_time - self.window_size:
			return False

		if src_ip not in self.syn_events:
			self.syn_events[src_ip] = deque()

		self._insert_ordered(self.syn_events[src_ip], timestamp)
		return True

	def add_connection_attempt(
		self,
		src_ip,
		dst_ip,
		dst_port,
		timestamp
	):
		effective_time = self._advance_time(timestamp)
		self._expire(effective_time)

		if timestamp <= effective_time - self.window_size:
			return None

		if src_ip not in self.events:
			self.events[src_ip] = deque()
			self.dst_ips[src_ip] = Counter()
			self.dst_ports[src_ip] = Counter()
			self.status_counts[src_ip] = Counter()

		attempt_id = next(self.attempt_ids)

		self._insert_ordered(
			self.events[src_ip],
			(timestamp, dst_ip, dst_port, attempt_id),
			key=lambda item: item[0]
		)

		self.attempts[attempt_id] = {
			"src_ip": src_ip,
			"status": "pending"
		}

		self.status_counts[src_ip]["pending"] += 1
		self.dst_ips[src_ip][dst_ip] += 1
		self.dst_ports[src_ip][dst_port] += 1

		return attempt_id

	def _build_host_stats(self, src_ip):
		syn_only_count = len(self.syn_events.get(src_ip, ()))

		if src_ip not in self.events:
			return {
				"connection_attempt_count": 0,
				"unique_dst_ips": 0,
				"unique_dst_ports": 0,
				"syn_only_count": syn_only_count,
				"successful_connections": 0,
				"rejected_connections": 0,
				"incomplete_connections": 0,
				"failed_connections": 0,
				"failed_connection_ratio": 0.0
			}

		statuses = self.status_counts[src_ip]

		successful = statuses["established"]
		rejected = statuses["rejected"]
		incomplete = statuses["incomplete"]

		failed = rejected + incomplete
		total = successful + failed

		return {
			"connection_attempt_count": len(self.events[src_ip]),
			"unique_dst_ips": len(self.dst_ips[src_ip]),
			"unique_dst_ports": len(self.dst_ports[src_ip]),
			"syn_only_count": syn_only_count,
			"successful_connections": successful,
			"rejected_connections": rejected,
			"incomplete_connections": incomplete,
			"failed_connections": failed,
			"failed_connection_ratio": (
				failed / total if total > 0 else 0.0
			)
		}

	def get_host_stats(self, src_ip, timestamp=None):
		if timestamp is not None:
			effective_time = self._advance_time(timestamp)
			self._expire(effective_time)

		return self._build_host_stats(src_ip)

	def get_active_hosts(self, timestamp=None):
		if timestamp is not None:
			effective_time = self._advance_time(timestamp)
			self._expire(effective_time)

		return sorted(set(self.events) | set(self.syn_events))

	def get_all_host_stats(self, timestamp=None):
		if timestamp is not None:
			effective_time = self._advance_time(timestamp)
			self._expire(effective_time)

		hosts = sorted(set(self.events) | set(self.syn_events))

		return {
			host: self._build_host_stats(host)
			for host in hosts
		}

	def update_connection_status(self, attempt_id, status):
		allowed_statuses = {
			"pending",
			"established",
			"rejected",
			"incomplete"
		}

		if status not in allowed_statuses:
			raise ValueError(f"Invalid connection status: {status}")

		attempt = self.attempts.get(attempt_id)

		if attempt is None:
			return False

		old_status = attempt["status"]

		if old_status != status:
			statuses = self.status_counts.get(attempt["src_ip"])

			if statuses is not None:
				statuses[old_status] -= 1
				statuses[status] += 1

			attempt["status"] = status

		return True
