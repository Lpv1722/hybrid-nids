from scapy.layers.inet import IP, TCP, UDP
from src.config import config
from src.detection.rule_engine import detect_host_rules
from src.processing.host_activity_tracker import HostActivityTracker


class FlowManager:
	def __init__(self, timeout=None):
		self.timeout = (
			timeout if timeout is not None
			else config["flow"]["idle_timeout"]
		)

		self.flows = {}
		self.completed_flows = []
		self.window_size = config["flow"]["window_size"]
		self.handshake_timeout = config["flow"]["handshake_timeout"]

		self.host_activity = HostActivityTracker(
			window_size=self.window_size
		)

	def get_flow_key(self, packet):
		ip = packet[IP]

		src_port = 0
		dst_port = 0

		if TCP in packet:
			src_port = packet[TCP].sport
			dst_port = packet[TCP].dport

		elif UDP in packet:
			src_port = packet[UDP].sport
			dst_port = packet[UDP].dport

		endpoints = tuple(sorted([
			(ip.src, src_port),
			(ip.dst, dst_port)
		]))

		return endpoints, ip.proto

	def create_flow(self, packet):
		ip = packet[IP]
		timestamp = float(packet.time)

		src_port = 0
		dst_port = 0

		if TCP in packet:
			src_port = packet[TCP].sport
			dst_port = packet[TCP].dport

		elif UDP in packet:
			src_port = packet[UDP].sport
			dst_port = packet[UDP].dport

		return {
			"src_ip": ip.src,
			"dst_ip": ip.dst,
			"src_port": src_port,
			"dst_port": dst_port,
			"protocol": ip.proto,
			"start_time": timestamp,
			"end_time": timestamp,
			"packet_count": 0,
			"total_bytes": 0,
			"fwd_packets": 0,
			"bwd_packets": 0,
			"fwd_bytes": 0,
			"bwd_bytes": 0,
			"syn_count": 0,
			"ack_count": 0,
			"fin_count": 0,
			"rst_count": 0,
			"syn_ack_count": 0,
			"handshake_timed_out": False,
			"syn_time": None,
			"syn_seen": False,
			"syn_ack_seen": False,
			"handshake_completed": False,
			"connection_rejected": False,
			"initiator_ip": None,
			"initiator_port": None,
			"initiator_known": False,
			"initial_syn_seq": None,
			"attempt_id": None,
			"_host_stats": None
		}

	def update_flow(self, flow, packet):
		ip = packet[IP]
		timestamp = float(packet.time)
		size = len(packet)

		flow["start_time"] = min(flow["start_time"], timestamp)
		flow["end_time"] = max(flow["end_time"], timestamp)
		flow["packet_count"] += 1
		flow["total_bytes"] += size

		src_port = 0

		if TCP in packet:
			src_port = packet[TCP].sport
		elif UDP in packet:
			src_port = packet[UDP].sport

		if (ip.src, src_port) == (flow["src_ip"], flow["src_port"]):
			flow["fwd_packets"] += 1
			flow["fwd_bytes"] += size
		else:
			flow["bwd_packets"] += 1
			flow["bwd_bytes"] += size

		if TCP in packet:
			flags = int(packet[TCP].flags)

			syn = bool(flags & 0x02)
			ack = bool(flags & 0x10)
			fin = bool(flags & 0x01)
			rst = bool(flags & 0x04)

			is_forward = (
				(ip.src, src_port) ==
				(flow["src_ip"], flow["src_port"])
			)

			if syn:
				flow["syn_count"] += 1
			if ack:
				flow["ack_count"] += 1
			if fin:
				flow["fin_count"] += 1
			if rst:
				flow["rst_count"] += 1

			if syn and ack:
				flow["syn_ack_count"] += 1

			if syn and not ack and not rst and is_forward:
				if not flow["syn_seen"]:
					flow["syn_time"] = timestamp

				flow["syn_seen"] = True

			elif syn and ack and not rst and not is_forward:
				if flow["syn_seen"]:
					flow["syn_ack_seen"] = True

			elif ack and not syn and not rst and is_forward:
				if (
					flow["syn_ack_seen"]
					and not flow["connection_rejected"]
					and not flow["handshake_completed"]
				):
					flow["handshake_completed"] = True
					flow["handshake_timed_out"] = False
					self.update_attempt_status(flow, "established")

			if rst and not flow["handshake_completed"]:
				if flow["syn_seen"]:
					flow["connection_rejected"] = True
					self.update_attempt_status(flow, "rejected")

	def finalize_flow(self, flow):
		duration = flow["end_time"] - flow["start_time"]

		flow["duration"] = duration

		flow["avg_packet_size"] = (
			flow["total_bytes"] / max(flow["packet_count"], 1)
		)

		flow["byte_ratio"] = (
			flow["bwd_bytes"] / max(flow["fwd_bytes"], 1)
		)

		flow["packets_per_second"] = (
			flow["packet_count"] / duration if duration > 0 else 0
		)

		flow["bytes_per_second"] = (
			flow["total_bytes"] / duration if duration > 0 else 0
		)

		if flow["protocol"] != 6:
			flow["connection_status"] = "not_tcp"

		elif flow["handshake_completed"]:
			flow["connection_status"] = "established"

		elif flow["connection_rejected"]:
			flow["connection_status"] = "rejected"

		elif flow["syn_seen"]:
			flow["connection_status"] = "incomplete"

		else:
			flow["connection_status"] = "unknown"

		if flow["connection_status"] == "incomplete":
			self.update_attempt_status(flow, "incomplete")

		elif flow["connection_status"] == "rejected":
			self.update_attempt_status(flow, "rejected")

		elif flow["connection_status"] == "established":
			self.update_attempt_status(flow, "established")

		return flow

	def _snapshot_active_flows(self, current_time=None):
		stats_by_host = self.host_activity.get_all_host_stats()

		for flow in self.flows.values():
			in_window = (
				current_time is None
				or current_time - flow["end_time"] < self.window_size
			)

			if in_window or flow.get("_host_stats") is None:
				stats = stats_by_host.get(flow["src_ip"])
				if stats is not None:
					flow["_host_stats"] = stats

	def add_host_features(self, flow, stats=None):
		snapshot = flow.pop("_host_stats", None)

		if stats is None:
			last_ts = self.host_activity.last_timestamp
			in_window = (
				last_ts is not None
				and last_ts - flow["end_time"] < self.window_size
			)

			if in_window or snapshot is None:
				stats = self.host_activity.get_host_stats(flow["src_ip"])
			else:
				stats = snapshot

		flow["unique_dst_ports"] = stats["unique_dst_ports"]
		flow["unique_dst_ips"] = stats["unique_dst_ips"]
		flow["connection_count"] = stats["connection_attempt_count"]
		flow["syn_only_count"] = stats["syn_only_count"]
		flow["successful_connections"] = stats["successful_connections"]
		flow["rejected_connections"] = stats["rejected_connections"]
		flow["incomplete_connections"] = stats["incomplete_connections"]
		flow["failed_connections"] = stats["failed_connections"]
		flow["failed_connection_ratio"] = stats["failed_connection_ratio"]

		return flow

	def process_packet(self, packet):
		if IP not in packet:
			return

		key = self.get_flow_key(packet)
		timestamp = float(packet.time)

		if key in self.flows:
			flow = self.flows[key]

			if timestamp - flow["end_time"] > self.timeout:
				finalized = self.finalize_flow(flow)
				self.add_host_features(finalized)
				self.completed_flows.append(finalized)
				del self.flows[key]

		if key in self.flows and TCP in packet:
			flow = self.flows[key]

			flags = int(packet[TCP].flags)

			syn = bool(flags & 0x02)
			ack = bool(flags & 0x10)
			rst = bool(flags & 0x04)

			if syn and not ack and not rst:
				if not self.is_syn_retransmission(flow, packet):
					finalized = self.finalize_flow(flow)
					self.add_host_features(finalized)
					self.completed_flows.append(finalized)
					del self.flows[key]

		is_new_flow = key not in self.flows

		if is_new_flow:
			self.flows[key] = self.create_flow(packet)

		self.update_initiator(self.flows[key], packet)
		self.track_connection_attempt(packet, is_new_flow)
		self.track_syn_packet(packet)

		self.update_flow(self.flows[key], packet)

	def check_handshake_timeouts(self, current_time):
		for flow in self.flows.values():
			if (
				flow["syn_seen"]
				and not flow["handshake_completed"]
				and not flow["connection_rejected"]
				and not flow["handshake_timed_out"]
				and flow["syn_time"] is not None
				and current_time - flow["syn_time"] >= self.handshake_timeout
			):
				flow["handshake_timed_out"] = True
				self.update_attempt_status(flow, "incomplete")

	def evaluate_rules(self, current_time):
		self.check_handshake_timeouts(current_time)
		self._snapshot_active_flows(current_time)
		return detect_host_rules(self.host_activity, current_time)

	def expire_flows(self, current_time):
		self.check_handshake_timeouts(current_time)
		self._snapshot_active_flows(current_time)

		ready_flows = list(self.completed_flows)
		self.completed_flows.clear()

		expiring = []

		for key, flow in list(self.flows.items()):
			if current_time - flow["end_time"] > self.timeout:
				expiring.append(self.finalize_flow(flow))
				del self.flows[key]

		self.host_activity.get_active_hosts(current_time)

		for flow in expiring:
			ready_flows.append(self.add_host_features(flow))

		return ready_flows

	def flush_flows(self):
		ready_flows = list(self.completed_flows)
		self.completed_flows.clear()

		finalized = [
			self.finalize_flow(flow)
			for flow in self.flows.values()
		]

		self.flows.clear()

		for flow in finalized:
			ready_flows.append(self.add_host_features(flow))

		return ready_flows

	def track_connection_attempt(self, packet, is_new_flow):
		if not is_new_flow or TCP not in packet:
			return

		flags = int(packet[TCP].flags)

		syn = bool(flags & 0x02)
		ack = bool(flags & 0x10)
		rst = bool(flags & 0x04)

		if not syn or ack or rst:
			return

		ip = packet[IP]
		tcp = packet[TCP]

		attempt_id = self.host_activity.add_connection_attempt(
			src_ip=ip.src,
			dst_ip=ip.dst,
			dst_port=tcp.dport,
			timestamp=float(packet.time)
		)

		flow_key = self.get_flow_key(packet)
		self.flows[flow_key]["attempt_id"] = attempt_id

	def track_syn_packet(self, packet):
		if TCP not in packet:
			return

		flags = int(packet[TCP].flags)

		syn = bool(flags & 0x02)
		ack = bool(flags & 0x10)
		rst = bool(flags & 0x04)

		if not syn or ack or rst:
			return

		self.host_activity.add_syn_packet(
			src_ip=packet[IP].src,
			timestamp=float(packet.time)
		)

	def update_initiator(self, flow, packet):
		if TCP not in packet:
			return

		flags = int(packet[TCP].flags)

		syn = bool(flags & 0x02)
		ack = bool(flags & 0x10)
		rst = bool(flags & 0x04)

		if flow["initiator_known"]:
			return

		if syn and not ack and not rst:
			flow["initiator_ip"] = packet[IP].src
			flow["initiator_port"] = packet[TCP].sport
			flow["initiator_known"] = True
			flow["initial_syn_seq"] = int(packet[TCP].seq)

	def is_syn_retransmission(self, flow, packet):
		if TCP not in packet:
			return False

		flags = int(packet[TCP].flags)

		syn = bool(flags & 0x02)
		ack = bool(flags & 0x10)
		rst = bool(flags & 0x04)

		if not syn or ack or rst:
			return False

		if not flow["initiator_known"]:
			return False

		same_source = (
			packet[IP].src == flow["initiator_ip"]
			and packet[TCP].sport == flow["initiator_port"]
		)

		same_sequence = (
			flow["initial_syn_seq"] == int(packet[TCP].seq)
		)

		return same_source and same_sequence

	def update_attempt_status(self, flow, status):
		attempt_id = flow.get("attempt_id")

		if attempt_id is None:
			return False

		return self.host_activity.update_connection_status(
			attempt_id,
			status
		)
