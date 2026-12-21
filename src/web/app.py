import argparse
import atexit
import tempfile
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

from src.config import config
from src.web.data_service import NIDSDataService
from src.web.live_service import LiveMonitorService


ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}


def _parse_optional_int(value):
	if value is None or value == "":
		return None
	try:
		return int(value)
	except ValueError:
		return None


def create_app(data_service=None, live_service=None):
	app = Flask(
		__name__,
		template_folder="templates",
		static_folder="static"
	)

	max_upload_mb = config.get("web", {}).get("max_upload_mb", 50)
	app.config["MAX_CONTENT_LENGTH"] = max_upload_mb * 1024 * 1024
	app.config["TEMPLATES_AUTO_RELOAD"] = True

	service = data_service if data_service is not None else NIDSDataService()
	live = live_service if live_service is not None else LiveMonitorService()

	app.extensions["nids_service"] = service
	app.extensions["nids_live"] = live
	atexit.register(live.stop)

	@app.route("/")
	def index():
		return render_template("index.html", max_upload_mb=max_upload_mb)

	@app.route("/api/health")
	def api_health():
		return jsonify(service.get_health())

	@app.route("/api/summary")
	def api_summary():
		source = request.args.get("source", "auto")
		run_id = _parse_optional_int(request.args.get("run_id"))
		pcap_file = request.args.get("pcap_file") or None
		return jsonify(service.get_summary(
			source=source,
			run_id=run_id,
			pcap_file=pcap_file
		))

	@app.route("/api/flows")
	def api_flows():
		source = request.args.get("source", "auto")
		run_id = _parse_optional_int(request.args.get("run_id"))
		pcap_file = request.args.get("pcap_file") or None
		status = request.args.get("status", "all")
		detection_source = request.args.get("detection_source", "all")
		search = request.args.get("search", "")
		sort_by = request.args.get("sort_by", "anomaly_score")
		sort_dir = request.args.get("sort_dir", "asc")
		page = _parse_optional_int(request.args.get("page")) or 1
		per_page = _parse_optional_int(request.args.get("per_page")) or 25

		return jsonify(service.get_flows(
			source=source,
			run_id=run_id,
			pcap_file=pcap_file,
			status=status,
			detection_source=detection_source,
			search=search,
			sort_by=sort_by,
			sort_dir=sort_dir,
			page=page,
			per_page=per_page
		))

	@app.route("/api/alerts")
	def api_alerts():
		source = request.args.get("source", "auto")
		run_id = _parse_optional_int(request.args.get("run_id"))
		pcap_file = request.args.get("pcap_file") or None
		alerts, source_used = service.get_rule_alerts(
			source=source,
			run_id=run_id
		)
		if pcap_file:
			alerts = [a for a in alerts if a.get("pcap_file") == pcap_file]
		return jsonify({
			"source_used": source_used,
			"count": len(alerts),
			"items": alerts
		})

	@app.route("/api/logs")
	def api_logs():
		limit = _parse_optional_int(request.args.get("limit")) or 100
		lines = service.get_logs(limit=limit)
		return jsonify({
			"count": len(lines),
			"lines": lines
		})

	@app.route("/api/runs")
	def api_runs():
		limit = _parse_optional_int(request.args.get("limit")) or 20
		return jsonify(service.get_runs(limit=limit))

	@app.route("/api/runs/<int:run_id>", methods=["DELETE"])
	def api_delete_run(run_id):
		try:
			return jsonify(service.delete_run(run_id))
		except RuntimeError as e:
			return jsonify({"error": str(e)}), 503
		except Exception as e:
			return jsonify({"error": f"Failed to delete run: {e}"}), 500

	@app.route("/api/db/stats")
	def api_db_stats():
		return jsonify(service.get_db_stats())

	@app.route("/api/db/clear", methods=["POST"])
	def api_db_clear():
		try:
			return jsonify(service.clear_database())
		except RuntimeError as e:
			return jsonify({"error": str(e)}), 503
		except Exception as e:
			return jsonify({"error": f"Failed to clear database: {e}"}), 500

	@app.route("/api/db/<action>", methods=["POST"])
	def api_db_control(action):
		if action not in ("start", "stop"):
			return jsonify({"error": "Invalid action (use 'start' or 'stop')"}), 400
		try:
			return jsonify(service.control_database(action))
		except RuntimeError as e:
			return jsonify({"error": str(e)}), 500

	@app.route("/api/config")
	def api_config():
		return jsonify(config)

	@app.route("/api/live/interfaces")
	def api_live_interfaces():
		return jsonify(live.get_interfaces_info())

	@app.route("/api/live/status")
	def api_live_status():
		return jsonify(live.get_status())

	@app.route("/api/live/start", methods=["POST"])
	def api_live_start():
		payload = request.get_json(silent=True) or {}
		interface = payload.get("interface")
		timeout = _parse_optional_int(payload.get("timeout"))
		use_sql = bool(payload.get("use_sql", False))

		try:
			status = live.start(
				interface=interface,
				timeout=timeout,
				use_sql=use_sql
			)
			return jsonify(status)
		except PermissionError as e:
			return jsonify({"error": str(e)}), 403
		except ValueError as e:
			return jsonify({"error": str(e)}), 400
		except RuntimeError as e:
			return jsonify({"error": str(e)}), 409

	@app.route("/api/live/stop", methods=["POST"])
	def api_live_stop():
		return jsonify(live.stop())

	@app.route("/api/live/clear", methods=["POST"])
	def api_live_clear():
		return jsonify(live.clear())

	@app.route("/api/analyze", methods=["POST"])
	def api_analyze():
		if "file" not in request.files:
			return jsonify({"error": "No file uploaded (field 'file' is required)"}), 400

		uploaded = request.files["file"]
		if not uploaded or not uploaded.filename:
			return jsonify({"error": "Empty filename"}), 400

		filename = secure_filename(uploaded.filename)
		ext = Path(filename).suffix.lower()

		if ext not in ALLOWED_EXTENSIONS:
			return jsonify({
				"error": f"Unsupported file type '{ext}'. Upload a .pcap or .pcapng file."
			}), 400

		save_to_db = request.form.get("save_to_db", "").lower() in (
			"1", "true", "yes", "on"
		)

		try:
			with tempfile.TemporaryDirectory() as tmpdir:
				temp_path = Path(tmpdir) / filename
				uploaded.save(temp_path)
				result = service.analyze_pcap_file(
					temp_path,
					filename=filename,
					save_to_db=save_to_db
				)
			return jsonify(result)
		except ValueError as e:
			return jsonify({"error": str(e)}), 400
		except Exception as e:
			return jsonify({"error": f"Failed to analyze PCAP: {e}"}), 500

	@app.errorhandler(413)
	def request_entity_too_large(_err):
		return jsonify({
			"error": f"File too large. Maximum allowed size is {max_upload_mb} MB."
		}), 413

	return app


def main():
	web_cfg = config.get("web", {})

	parser = argparse.ArgumentParser(
		description="Hybrid NIDS Flask Web Dashboard"
	)
	parser.add_argument(
		"--host",
		default=web_cfg.get("host", "127.0.0.1")
	)
	parser.add_argument(
		"--port",
		type=int,
		default=web_cfg.get("port", 5000)
	)
	parser.add_argument(
		"--debug",
		action="store_true"
	)

	args = parser.parse_args()
	app = create_app()
	print(f"Starting Hybrid NIDS Web UI at http://{args.host}:{args.port}", flush=True)
	app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
	main()
