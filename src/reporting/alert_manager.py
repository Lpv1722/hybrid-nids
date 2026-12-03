from src.config import config


class AlertManager:
	def __init__(self, window_size=None):
		self.window_size = (
			window_size if window_size is not None
			else config["flow"]["window_size"]
		)
		self.last_alerts = {}

	def should_alert(self, alert):
		rule_alert = alert.get("rule_alert", "")

		if not rule_alert:
			return True

		timestamp = alert.get(
			"timestamp",
			alert.get("start_time", 0)
		)

		key = (
			alert["src_ip"],
			rule_alert
		)

		last_time = self.last_alerts.get(key)

		if (
			last_time is not None
			and timestamp - last_time < self.window_size
		):
			return alert.get("ml_status") == "Anomaly"

		self.last_alerts[key] = timestamp

		return True

	def cleanup(self, current_time):
		self.last_alerts = {
			key: ts
			for key, ts in self.last_alerts.items()
			if current_time - ts < self.window_size
		}
