import math
import os
from collections import deque
from pathlib import Path

import numpy as np
import pandas as pd
import psycopg

from src.config import config
from src.database.database import get_connection
from src.detection.anomaly_detector import AnomalyDetector, MODEL_PATH
from src.processing.flow_extractor import extract_pcap


ROOT_DIR = Path(__file__).resolve().parents[2]

PROTO_NAMES = {
	1: "ICMP",
	2: "IGMP",
	6: "TCP",
	17: "UDP"
}

FLOW_DISPLAY_COLUMNS = [
	"src_ip",
	"dst_ip",
	"src_port",
	"dst_port",
	"protocol",
	"packet_count",
	"total_bytes",
	"duration",
	"anomaly_score",
	"status",
	"detection_source",
	"rule_alert",
	"connection_status",
	"unique_dst_ports",
	"unique_dst_ips",
	"syn_only_count",
	"failed_connection_ratio",
	"pcap_file"
]

SORTABLE_COLUMNS = {
	"anomaly_score",
	"packet_count",
	"total_bytes",
	"duration",
	"src_ip",
	"dst_ip",
	"dst_port",
	"syn_only_count",
	"failed_connection_ratio"
}


def _clean_value(value):
	if value is None:
		return None
	if isinstance(value, (float, np.floating)):
		if math.isnan(value) or math.isinf(value):
			return None
		return round(float(value), 6)
	if isinstance(value, (int, np.integer)):
		return int(value)
	if isinstance(value, (bool, np.bool_)):
		return bool(value)
	if pd.isna(value):
		return None
	return str(value)


def _df_to_records(df, columns=None):
	if df.empty:
		return []

	if columns is not None:
		existing = [col for col in columns if col in df.columns]
		df = df[existing]

	records = []
	for row in df.to_dict(orient="records"):
		records.append({k: _clean_value(v) for k, v in row.items()})
	return records


class NIDSDataService:
	def __init__(
		self,
		anomalies_path=None,
		rule_alerts_path=None,
		log_path=None,
		model_path=None
	):
		self.anomalies_path = Path(
			anomalies_path if anomalies_path is not None
			else ROOT_DIR / "data/anomalies.csv"
		)
		self.rule_alerts_path = Path(
			rule_alerts_path if rule_alerts_path is not None
			else ROOT_DIR / "data/rule_alerts.csv"
		)
		self.log_path = Path(
			log_path if log_path is not None
			else ROOT_DIR / config["logging"]["path"]
		)
		self.model_path = Path(
			model_path if model_path is not None
			else ROOT_DIR / MODEL_PATH
		)
		self._detector = None

	def get_detector(self):
		if self._detector is None:
			self._detector = AnomalyDetector(model_path=self.model_path)
		return self._detector

	def is_db_available(self):
		if not os.environ.get("POSTGRES_PASSWORD"):
			return False

		try:
			with get_connection() as conn:
				conn.execute("SELECT 1")
			return True
		except (psycopg.Error, KeyError, OSError):
			return False

	def get_health(self):
		db_ok = self.is_db_available()
		csv_ok = self.anomalies_path.exists()
		alerts_ok = self.rule_alerts_path.exists()
		model_ok = self.model_path.exists()

		return {
			"status": "ok",
			"database_connected": db_ok,
			"csv_available": csv_ok,
			"rule_alerts_available": alerts_ok,
			"model_available": model_ok,
			"log_available": self.log_path.exists(),
			"default_source": "csv" if csv_ok else ("postgres" if db_ok else "none")
		}

	def _load_csv_flows(self):
		if not self.anomalies_path.exists():
			return pd.DataFrame()

		df = pd.read_csv(self.anomalies_path)
		if df.empty:
			return df

		if "rule_alert" in df.columns:
			df["rule_alert"] = df["rule_alert"].fillna("").astype(str)
		else:
			df["rule_alert"] = ""

		if "detection_source" in df.columns:
			df["detection_source"] = df["detection_source"].fillna("None").astype(str)
		else:
			df["detection_source"] = "None"

		if "status" not in df.columns:
			df["status"] = "Normal"

		return df

	def _load_postgres_flows(self, run_id=None):
		if not self.is_db_available():
			return pd.DataFrame()

		query = """
			SELECT
				nf.id,
				nf.run_id,
				HOST(nf.src_ip) AS src_ip,
				HOST(nf.dst_ip) AS dst_ip,
				nf.src_port,
				nf.dst_port,
				nf.protocol,
				nf.packet_count,
				nf.total_bytes,
				nf.duration,
				nf.anomaly_score,
				nf.status,
				COALESCE(a.detection_source, 'None') AS detection_source,
				COALESCE(a.rule_alert, '') AS rule_alert
			FROM network_flows nf
			LEFT JOIN alerts a ON a.flow_id = nf.id
		"""
		params = []

		if run_id is not None:
			query += " WHERE nf.run_id = %s"
			params.append(int(run_id))

		query += " ORDER BY nf.id DESC LIMIT 10000"

		try:
			with get_connection() as conn:
				with conn.cursor() as cur:
					cur.execute(query, params)
					rows = cur.fetchall()
					columns = [desc.name for desc in cur.description]

			if not rows:
				return pd.DataFrame(columns=columns)

			return pd.DataFrame(rows, columns=columns)
		except (psycopg.Error, KeyError, OSError):
			return pd.DataFrame()

	def load_flows_df(self, source="auto", run_id=None):
		if source == "postgres" or run_id is not None:
			df = self._load_postgres_flows(run_id=run_id)
			return df, "postgres"

		if source == "csv":
			df = self._load_csv_flows()
			return df, "csv"

		# auto mode: prefer CSV if available, fallback to PostgreSQL
		df = self._load_csv_flows()
		if not df.empty:
			return df, "csv"

		df = self._load_postgres_flows()
		if not df.empty:
			return df, "postgres"

		return pd.DataFrame(), "none"

	def get_rule_alerts(self, source="auto", run_id=None):
		if source == "postgres" or run_id is not None:
			return self._get_postgres_alerts(run_id=run_id), "postgres"

		if self.rule_alerts_path.exists():
			df = pd.read_csv(self.rule_alerts_path)
			if not df.empty:
				return _df_to_records(df), "csv"
			return [], "csv"

		if source == "auto" and self.is_db_available():
			return self._get_postgres_alerts(), "postgres"

		return [], "none"

	def _get_postgres_alerts(self, run_id=None):
		if not self.is_db_available():
			return []

		query = """
			SELECT
				a.id,
				a.created_at AS timestamp,
				COALESCE(HOST(nf.src_ip), 'N/A') AS src_ip,
				a.detection_source,
				COALESCE(a.rule_alert, '') AS rule_alert,
				nf.dst_ip,
				nf.dst_port,
				nf.run_id
			FROM alerts a
			LEFT JOIN network_flows nf ON nf.id = a.flow_id
			WHERE a.rule_alert IS NOT NULL AND a.rule_alert <> ''
		"""
		params = []

		if run_id is not None:
			query += " AND nf.run_id = %s"
			params.append(int(run_id))

		query += " ORDER BY a.created_at DESC LIMIT 200"

		try:
			with get_connection() as conn:
				with conn.cursor() as cur:
					cur.execute(query, params)
					rows = cur.fetchall()
					columns = [desc.name for desc in cur.description]

			df = pd.DataFrame(rows, columns=columns)
			return _df_to_records(df)
		except (psycopg.Error, KeyError, OSError):
			return []

	def get_runs(self, limit=20):
		if not self.is_db_available():
			return {"available": False, "runs": []}

		query = """
			SELECT
				ar.id,
				ar.mode,
				ar.started_at,
				COUNT(DISTINCT nf.id) AS flow_count,
				COUNT(DISTINCT a.id) AS alert_count
			FROM analysis_runs ar
			LEFT JOIN network_flows nf ON nf.run_id = ar.id
			LEFT JOIN alerts a ON a.flow_id = nf.id
			GROUP BY ar.id, ar.mode, ar.started_at
			ORDER BY ar.started_at DESC
			LIMIT %s
		"""

		try:
			with get_connection() as conn:
				with conn.cursor() as cur:
					cur.execute(query, (int(limit),))
					rows = cur.fetchall()
					columns = [desc.name for desc in cur.description]

			df = pd.DataFrame(rows, columns=columns)
			return {
				"available": True,
				"runs": _df_to_records(df)
			}
		except (psycopg.Error, KeyError, OSError):
			return {"available": False, "runs": []}

	def summarize_dataframe(self, df, rule_alerts=None, source_used="csv"):
		rule_alerts = rule_alerts or []

		if df.empty:
			return {
				"source_used": source_used,
				"total_flows": 0,
				"normal_flows": 0,
				"anomalous_flows": 0,
				"anomaly_rate": 0.0,
				"rule_alert_count": len(rule_alerts),
				"unique_src_ips": 0,
				"unique_dst_ips": 0,
				"pcap_files": [],
				"detection_breakdown": {
					"Normal": 0,
					"ML": 0,
					"Rule": 0,
					"ML + Rule": 0
				},
				"protocol_breakdown": {},
				"top_anomalous_sources": [],
				"top_dst_ports": [],
				"score_histogram": []
			}

		anomalies = df[df["status"] == "Anomaly"]
		total = len(df)
		anom_count = len(anomalies)
		normal_count = total - anom_count
		anomaly_rate = round((anom_count / total) * 100, 2) if total else 0.0

		src_counts = df["detection_source"].value_counts().to_dict()
		detection_breakdown = {
			"Normal": int(normal_count),
			"ML": int(src_counts.get("ML", 0)),
			"Rule": int(src_counts.get("Rule", 0)),
			"ML + Rule": int(src_counts.get("ML + Rule", 0))
		}

		protocol_breakdown = {}
		if "protocol" in df.columns:
			for proto, cnt in df["protocol"].value_counts().items():
				label = PROTO_NAMES.get(int(proto), f"Proto {int(proto)}")
				protocol_breakdown[label] = int(cnt)

		top_sources = []
		if not anomalies.empty and "src_ip" in anomalies.columns:
			for ip, cnt in anomalies["src_ip"].value_counts().head(8).items():
				top_sources.append({"ip": str(ip), "count": int(cnt)})

		top_ports = []
		port_df = anomalies if not anomalies.empty else df
		if "dst_port" in port_df.columns:
			for port, cnt in port_df["dst_port"].value_counts().head(8).items():
				top_ports.append({"port": int(port), "count": int(cnt)})

		histogram = []
		if "anomaly_score" in df.columns:
			scores = df["anomaly_score"].dropna().to_numpy(dtype=float)
			if len(scores) > 0:
				counts, edges = np.histogram(scores, bins=12)
				for idx, count in enumerate(counts):
					histogram.append({
						"bin_start": round(float(edges[idx]), 4),
						"bin_end": round(float(edges[idx + 1]), 4),
						"count": int(count)
					})

		pcap_files = []
		if "pcap_file" in df.columns:
			pcap_files = sorted(
				str(x) for x in df["pcap_file"].dropna().unique().tolist()
			)

		return {
			"source_used": source_used,
			"total_flows": int(total),
			"normal_flows": int(normal_count),
			"anomalous_flows": int(anom_count),
			"anomaly_rate": anomaly_rate,
			"rule_alert_count": len(rule_alerts),
			"unique_src_ips": int(df["src_ip"].nunique()) if "src_ip" in df.columns else 0,
			"unique_dst_ips": int(df["dst_ip"].nunique()) if "dst_ip" in df.columns else 0,
			"pcap_files": pcap_files,
			"detection_breakdown": detection_breakdown,
			"protocol_breakdown": protocol_breakdown,
			"top_anomalous_sources": top_sources,
			"top_dst_ports": top_ports,
			"score_histogram": histogram
		}

	def get_summary(self, source="auto", run_id=None):
		df, source_used = self.load_flows_df(source=source, run_id=run_id)
		rule_alerts, _ = self.get_rule_alerts(source=source, run_id=run_id)
		return self.summarize_dataframe(
			df,
			rule_alerts=rule_alerts,
			source_used=source_used
		)

	def get_flows(
		self,
		source="auto",
		run_id=None,
		status=None,
		detection_source=None,
		search=None,
		sort_by="anomaly_score",
		sort_dir="asc",
		page=1,
		per_page=25
	):
		df, source_used = self.load_flows_df(source=source, run_id=run_id)

		if df.empty:
			return {
				"source_used": source_used,
				"items": [],
				"total": 0,
				"page": 1,
				"per_page": per_page,
				"total_pages": 1
			}

		filtered = df

		if status and status != "all":
			filtered = filtered[filtered["status"] == status]

		if detection_source and detection_source != "all":
			filtered = filtered[filtered["detection_source"] == detection_source]

		if search:
			term = search.strip().lower()
			mask = pd.Series(False, index=filtered.index)
			for col in ("src_ip", "dst_ip", "dst_port", "src_port", "rule_alert", "pcap_file"):
				if col in filtered.columns:
					mask |= filtered[col].astype(str).str.lower().str.contains(
						term, regex=False, na=False
					)
			filtered = filtered[mask]

		if sort_by in SORTABLE_COLUMNS and sort_by in filtered.columns:
			ascending = sort_dir != "desc"
			filtered = filtered.sort_values(
				by=sort_by,
				ascending=ascending,
				na_position="last"
			)

		total = len(filtered)
		per_page = max(1, min(int(per_page), 200))
		total_pages = max(1, math.ceil(total / per_page))
		page = max(1, min(int(page), total_pages))

		start = (page - 1) * per_page
		end = start + per_page
		page_df = filtered.iloc[start:end]

		return {
			"source_used": source_used,
			"items": _df_to_records(page_df, columns=FLOW_DISPLAY_COLUMNS),
			"total": int(total),
			"page": int(page),
			"per_page": int(per_page),
			"total_pages": int(total_pages)
		}

	def get_logs(self, limit=100):
		if not self.log_path.exists():
			return []

		limit = max(1, min(int(limit), 500))
		lines = deque(maxlen=limit)

		with open(self.log_path, encoding="utf-8", errors="replace") as f:
			for line in f:
				stripped = line.strip()
				if stripped:
					lines.append(stripped)

		return list(reversed(lines))

	def analyze_pcap_file(self, pcap_path, filename=None):
		flows, rule_alerts = extract_pcap(pcap_path)

		if not flows:
			raise ValueError("No IPv4 flows extracted from uploaded PCAP")

		df = pd.DataFrame(flows)
		if filename:
			df["pcap_file"] = filename
			for alert in rule_alerts:
				alert["pcap_file"] = filename

		detector = self.get_detector()
		results = detector.detect(df)

		summary = self.summarize_dataframe(
			results,
			rule_alerts=rule_alerts,
			source_used="upload"
		)

		anomalies = results[results["status"] == "Anomaly"].sort_values(
			"anomaly_score"
		)

		top_flows = _df_to_records(
			anomalies.head(50) if not anomalies.empty else results.head(50),
			columns=FLOW_DISPLAY_COLUMNS
		)

		clean_alerts = [
			{k: _clean_value(v) for k, v in alert.items()}
			for alert in rule_alerts
		]

		return {
			"filename": filename or Path(pcap_path).name,
			"summary": summary,
			"rule_alerts": clean_alerts,
			"flows": top_flows
		}
