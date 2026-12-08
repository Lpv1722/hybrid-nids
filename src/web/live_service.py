import os
import threading
import time
from collections import deque

import pandas as pd
import psycopg
from scapy.all import AsyncSniffer, get_if_list
from scapy.layers.inet import IP

from src.config import config
from src.database.database import (
	create_analysis_run,
	save_host_alert,
	save_live_alert
)
from src.detection.anomaly_detector import AnomalyDetector, MODEL_PATH
from src.processing.flow_manager import FlowManager
from src.reporting.alert_logger import setup_logger
from src.reporting.alert_manager import AlertManager
from src.web.data_service import FLOW_DISPLAY_COLUMNS, ROOT_DIR, _clean_value


def list_network_interfaces():
	try:
		ifaces = list(get_if_list())
	except Exception:
		sys_net = "/sys/class/net"
		ifaces = os.listdir(sys_net) if os.path.isdir(sys_net) else []

	preferred = ("eth0", "wlan0", "ens33", "enp0s3", "lo")

	def sort_key(name):
		if name in preferred:
			return (0, preferred.index(name), name)
		return (1, 0, name)

	return sorted(set(ifaces), key=sort_key)


class LiveMonitorService:
	def __init__(self, model_path=None, sniffer_factory=None, enable_logging=True):
		self.model_path = (
			model_path if model_path is not None
			else ROOT_DIR / MODEL_PATH
		)
		self._sniffer_factory = sniffer_factory
		self._enable_logging = enable_logging

		self._lock = threading.RLock()
		self._stop_event = threading.Event()
		self._sniffer = None
		self._monitor_thread = None

		self._manager = None
		self._alert_manager = None
		self._detector = None
		self._logger = None

		self.running = False
		self.interface = None
		self.timeout = config["flow"]["idle_timeout"]
		self.use_sql = False
		self.run_id = None
		self.started_at = None
		self.error = None

		self.packets_captured = 0
		self.bytes_captured = 0
		self.completed_flows_count = 0
		self.anomalies_count = 0
		self.rule_alerts_count = 0

		self._window_packets = 0
		self._window_bytes = 0
		self._window_alerts = 0
		self.current_pps = 0
		self.current_bps = 0

		self.traffic_history = deque(maxlen=60)
		self.recent_alerts = deque(maxlen=200)
		self.recent_flows = deque(maxlen=200)

	def _get_detector(self):
		if self._detector is None:
			self._detector = AnomalyDetector(model_path=self.model_path)
		return self._detector

	def has_capture_privileges(self):
		return hasattr(os, "geteuid") and os.geteuid() == 0

	def get_interfaces_info(self):
		return {
			"interfaces": list_network_interfaces(),
			"is_root": self.has_capture_privileges()
		}

	def _handle_packet(self, packet):
		if IP not in packet:
			return

		size = len(packet)
		with self._lock:
			if self._manager is None:
				return
			self._manager.process_packet(packet)
			self.packets_captured += 1
			self.bytes_captured += size
			self._window_packets += 1
			self._window_bytes += size

	def _record_rule_alerts(self, alerts):
		for alert in alerts:
			if not self._alert_manager.should_alert(alert):
				continue

			clean = {k: _clean_value(v) for k, v in alert.items()}
			clean["alert_type"] = "rule"
			clean["time_str"] = time.strftime(
				"%H:%M:%S",
				time.localtime(alert.get("timestamp", time.time()))
			)

			self.recent_alerts.appendleft(clean)
			self.rule_alerts_count += 1
			self._window_alerts += 1

			if self._logger is not None:
				self._logger.info(
					f"{clean['rule_alert']} | "
					f"Source: {clean['src_ip']} | "
					f"Ports: {clean['unique_dst_ports']} | "
					f"IPs: {clean['unique_dst_ips']} | "
					f"SYN: {clean['syn_only_count']} | "
					f"Failed ratio: {clean['failed_connection_ratio']:.2f} | "
					f"Detection: {clean['detection_source']}"
				)

			if self.use_sql and self.run_id is not None:
				try:
					save_host_alert(alert)
				except (psycopg.Error, KeyError, OSError):
					pass

	def _process_completed_flows(self, flows):
		if not flows:
			return

		df = pd.DataFrame(flows)
		detector = self._get_detector()
		results = detector.detect(df)

		with self._lock:
			self.completed_flows_count += len(results)

			for _, row in results.iterrows():
				record = {
					col: _clean_value(row[col])
					for col in FLOW_DISPLAY_COLUMNS
					if col in row.index
				}
				self.recent_flows.appendleft(record)

				if row["status"] != "Anomaly":
					continue

				self.anomalies_count += 1

				if not self._alert_manager.should_alert(row):
					continue

				if not row["rule_alert"]:
					ml_alert = {
						"alert_type": "ml",
						"timestamp": _clean_value(row.get("end_time", time.time())),
						"time_str": time.strftime("%H:%M:%S"),
						"src_ip": record.get("src_ip"),
						"dst_ip": record.get("dst_ip"),
						"src_port": record.get("src_port"),
						"dst_port": record.get("dst_port"),
						"rule_alert": "ML Anomaly",
						"detection_source": record.get("detection_source", "ML"),
						"anomaly_score": record.get("anomaly_score")
					}
					self.recent_alerts.appendleft(ml_alert)
					self._window_alerts += 1

					if self._logger is not None:
						self._logger.info(
							f"ML Anomaly | "
							f"Source: {record['src_ip']} | "
							f"Destination: {record['dst_ip']} | "
							f"Score: {record['anomaly_score']:.4f}"
						)

				if self.use_sql and self.run_id is not None:
					try:
						save_live_alert(row, self.run_id)
					except (psycopg.Error, KeyError, OSError):
						pass

	def step(self, now=None):
		now = time.time() if now is None else now
		completed = []

		with self._lock:
			if self._manager is None:
				return

			rule_alerts = self._manager.evaluate_rules(now)
			self._record_rule_alerts(rule_alerts)

			completed = self._manager.expire_flows(now)
			self._alert_manager.cleanup(now)

			self.current_pps = self._window_packets
			self.current_bps = self._window_bytes
			self.traffic_history.append({
				"time": time.strftime("%H:%M:%S", time.localtime(now)),
				"pps": self._window_packets,
				"bps": self._window_bytes,
				"alerts": self._window_alerts
			})
			self._window_packets = 0
			self._window_bytes = 0
			self._window_alerts = 0

		if completed:
			self._process_completed_flows(completed)

	def _monitor_loop(self):
		interval = max(0.5, float(config["capture"].get("check_interval", 1)))
		while not self._stop_event.wait(interval):
			try:
				self.step()
			except Exception as e:
				with self._lock:
					self.error = f"Monitor error: {e}"

	def start(self, interface, timeout=None, use_sql=False):
		if not interface:
			raise ValueError("Network interface is required")

		available = list_network_interfaces()
		if available and interface not in available and self._sniffer_factory is None:
			raise ValueError(f"Unknown network interface: {interface}")

		with self._lock:
			if self.running:
				raise RuntimeError(
					f"Live capture is already running on {self.interface}"
				)

			self.timeout = (
				int(timeout) if timeout is not None
				else config["flow"]["idle_timeout"]
			)
			self.interface = interface
			self.use_sql = bool(use_sql)
			self.run_id = None
			self.error = None

			self._manager = FlowManager(timeout=self.timeout)
			self._alert_manager = AlertManager()
			if self._enable_logging:
				try:
					self._logger = setup_logger()
				except OSError:
					self._logger = None
			else:
				self._logger = None
			self._stop_event.clear()

			self.packets_captured = 0
			self.bytes_captured = 0
			self.completed_flows_count = 0
			self.anomalies_count = 0
			self.rule_alerts_count = 0
			self._window_packets = 0
			self._window_bytes = 0
			self._window_alerts = 0
			self.current_pps = 0
			self.current_bps = 0
			self.traffic_history.clear()
			self.recent_alerts.clear()
			self.recent_flows.clear()

		# Warm up detector before starting capture
		self._get_detector()

		if self.use_sql:
			try:
				self.run_id = create_analysis_run("live")
			except (psycopg.Error, KeyError, OSError):
				self.run_id = None

		try:
			if self._sniffer_factory is not None:
				sniffer = self._sniffer_factory(
					iface=interface,
					prn=self._handle_packet
				)
			else:
				sniffer = AsyncSniffer(
					iface=interface,
					prn=self._handle_packet,
					store=False
				)
			sniffer.start()
		except PermissionError as e:
			with self._lock:
				self.error = (
					"Permission denied opening network interface. "
					"Start the web server with sudo: "
					"sudo venv/bin/python main.py --mode web"
				)
				self._manager = None
			raise PermissionError(self.error) from e
		except Exception as e:
			with self._lock:
				self.error = f"Failed to start capture on {interface}: {e}"
				self._manager = None
			raise RuntimeError(self.error) from e

		with self._lock:
			self._sniffer = sniffer
			self.running = True
			self.started_at = time.time()
			self._monitor_thread = threading.Thread(
				target=self._monitor_loop,
				name="nids-live-monitor",
				daemon=True
			)
			self._monitor_thread.start()

		return self.get_status()

	def stop(self):
		sniffer = None
		monitor_thread = None

		with self._lock:
			if not self.running:
				was_running = False
			else:
				was_running = True
				self.running = False
				self._stop_event.set()
				sniffer = self._sniffer
				self._sniffer = None
				monitor_thread = self._monitor_thread
				self._monitor_thread = None

		if not was_running:
			return self.get_status()

		if sniffer is not None:
			try:
				sniffer.stop()
			except Exception:
				pass

		if monitor_thread is not None:
			monitor_thread.join(timeout=3)

		flushed = []
		with self._lock:
			if self._manager is not None:
				now = time.time()
				rule_alerts = self._manager.evaluate_rules(now)
				self._record_rule_alerts(rule_alerts)
				flushed = self._manager.flush_flows()
			self.current_pps = 0
			self.current_bps = 0

		if flushed:
			self._process_completed_flows(flushed)

		return self.get_status()

	def clear(self):
		with self._lock:
			self.packets_captured = 0
			self.bytes_captured = 0
			self.completed_flows_count = 0
			self.anomalies_count = 0
			self.rule_alerts_count = 0
			self.traffic_history.clear()
			self.recent_alerts.clear()
			self.recent_flows.clear()
			self.error = None

		return self.get_status()

	def get_status(self):
		with self._lock:
			active_hosts = []
			active_flows_count = 0

			if self._manager is not None:
				active_flows_count = len(self._manager.flows)
				all_stats = self._manager.host_activity.get_all_host_stats()
				for src_ip, stats in all_stats.items():
					active_hosts.append({
						"src_ip": src_ip,
						"connection_attempt_count": stats["connection_attempt_count"],
						"unique_dst_ports": stats["unique_dst_ports"],
						"unique_dst_ips": stats["unique_dst_ips"],
						"syn_only_count": stats["syn_only_count"],
						"failed_connections": stats["failed_connections"],
						"failed_connection_ratio": round(
							float(stats["failed_connection_ratio"]), 4
						)
					})
				active_hosts.sort(
					key=lambda h: (h["syn_only_count"], h["unique_dst_ports"]),
					reverse=True
				)

			uptime = (
				int(time.time() - self.started_at)
				if self.running and self.started_at is not None
				else 0
			)

			return {
				"running": self.running,
				"interface": self.interface,
				"timeout": self.timeout,
				"use_sql": self.use_sql,
				"run_id": self.run_id,
				"is_root": self.has_capture_privileges(),
				"uptime_seconds": uptime,
				"error": self.error,
				"packets_captured": self.packets_captured,
				"bytes_captured": self.bytes_captured,
				"current_pps": self.current_pps,
				"current_bps": self.current_bps,
				"active_flows_count": active_flows_count,
				"completed_flows_count": self.completed_flows_count,
				"anomalies_count": self.anomalies_count,
				"rule_alerts_count": self.rule_alerts_count,
				"active_hosts": active_hosts[:25],
				"traffic_history": list(self.traffic_history),
				"recent_alerts": list(self.recent_alerts)[:50],
				"recent_flows": list(self.recent_flows)[:50]
			}
