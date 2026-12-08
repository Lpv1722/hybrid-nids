const PROTO_MAP = { 1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP" };

const state = {
	source: "auto",
	runId: "",
	page: 1,
	perPage: 25,
	totalPages: 1,
	timer: null,
	liveTimer: null,
	liveRunning: false
};

function esc(value) {
	if (value === null || value === undefined) return "";
	return String(value)
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;");
}

function formatBytes(bytes) {
	if (bytes === null || bytes === undefined) return "—";
	const n = Number(bytes);
	if (Number.isNaN(n)) return "—";
	if (n < 1024) return `${n} B`;
	if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
	return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function formatScore(score) {
	if (score === null || score === undefined) return "—";
	return Number(score).toFixed(4);
}

function formatRatio(ratio) {
	if (ratio === null || ratio === undefined) return "—";
	return `${(Number(ratio) * 100).toFixed(1)}%`;
}

function detectorPill(source) {
	if (source === "ML + Rule") return `<span class="pill pill-purple">ML + Rule</span>`;
	if (source === "Rule") return `<span class="pill pill-warn">Rule</span>`;
	if (source === "ML") return `<span class="pill pill-info">ML</span>`;
	return `<span class="pill pill-muted">None</span>`;
}

function statusPill(status) {
	if (status === "Anomaly") return `<span class="pill pill-danger">Anomaly</span>`;
	return `<span class="pill pill-ok">Normal</span>`;
}

function queryParams(extra = {}) {
	const params = new URLSearchParams();
	params.set("source", state.source);
	if (state.runId) params.set("run_id", state.runId);
	for (const [k, v] of Object.entries(extra)) {
		if (v !== undefined && v !== null && v !== "") params.set(k, String(v));
	}
	return params.toString();
}

async function fetchJson(url, options = {}) {
	const res = await fetch(url, options);
	const data = await res.json();
	if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
	return data;
}

function renderBarList(containerId, items, colorFn) {
	const el = document.getElementById(containerId);
	if (!items.length) {
		el.innerHTML = `<div class="muted">No data available</div>`;
		return;
	}
	const maxVal = Math.max(...items.map((i) => i.value), 1);
	el.innerHTML = items.map((item) => {
		const pct = Math.max(2, (item.value / maxVal) * 100);
		const cls = colorFn ? colorFn(item) : "";
		return `
			<div class="bar-row">
				<div class="bar-meta">
					<span class="mono">${esc(item.label)}</span>
					<span class="mono muted">${esc(item.display ?? item.value)}</span>
				</div>
				<div class="bar-track">
					<div class="bar-fill ${cls}" style="width: ${pct.toFixed(1)}%"></div>
				</div>
			</div>
		`;
	}).join("");
}

function renderHistogram(bins) {
	const box = document.getElementById("score-histogram");
	if (!bins || !bins.length) {
		box.innerHTML = `<div class="muted">No anomaly scores available</div>`;
		return;
	}

	const width = 560;
	const height = 200;
	const padL = 36;
	const padR = 14;
	const padT = 16;
	const padB = 34;
	const chartW = width - padL - padR;
	const chartH = height - padT - padB;
	const maxCount = Math.max(...bins.map((b) => b.count), 1);
	const barW = chartW / bins.length;

	const bars = bins.map((bin, idx) => {
		const h = (bin.count / maxCount) * chartH;
		const x = padL + idx * barW + 2;
		const y = padT + chartH - h;
		const mid = (bin.bin_start + bin.bin_end) / 2;
		const fill = mid < 0 ? "#ef4444" : "#38bdf8";
		return `
			<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(4, barW - 4).toFixed(1)}" height="${Math.max(1, h).toFixed(1)}" rx="3" fill="${fill}" opacity="0.85">
				<title>[${bin.bin_start}, ${bin.bin_end}]: ${bin.count} flows</title>
			</rect>
		`;
	}).join("");

	const minEdge = bins[0].bin_start;
	const maxEdge = bins[bins.length - 1].bin_end;
	let zeroLine = "";
	if (minEdge < 0 && maxEdge > 0) {
		const zeroX = padL + ((0 - minEdge) / (maxEdge - minEdge)) * chartW;
		zeroLine = `
			<line x1="${zeroX.toFixed(1)}" y1="${padT}" x2="${zeroX.toFixed(1)}" y2="${padT + chartH}" stroke="#f59e0b" stroke-dasharray="4 3" stroke-width="1.5" />
			<text x="${(zeroX + 4).toFixed(1)}" y="${padT + 10}" fill="#fbbf24" font-size="10" font-family="monospace">0.0</text>
		`;
	}

	box.innerHTML = `
		<svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
			<line x1="${padL}" y1="${padT + chartH}" x2="${width - padR}" y2="${padT + chartH}" stroke="#262626" />
			${bars}
			${zeroLine}
			<text x="${padL}" y="${height - 10}" fill="#8a8a8a" font-size="10" font-family="monospace">${minEdge.toFixed(2)}</text>
			<text x="${width - padR}" y="${height - 10}" text-anchor="end" fill="#8a8a8a" font-size="10" font-family="monospace">${maxEdge.toFixed(2)}</text>
			<text x="4" y="${padT + 10}" fill="#8a8a8a" font-size="10" font-family="monospace">${maxCount}</text>
		</svg>
	`;
}

async function loadHealth() {
	try {
		const h = await fetchJson("/api/health");
		const dbEl = document.getElementById("db-status");
		dbEl.textContent = h.database_connected ? "DB: Connected" : "DB: Offline";
		dbEl.className = `pill ${h.database_connected ? "pill-ok" : "pill-muted"}`;

		const mlEl = document.getElementById("model-status");
		mlEl.textContent = h.model_available ? "ML: Ready" : "ML: Missing";
		mlEl.className = `pill ${h.model_available ? "pill-info" : "pill-danger"}`;
	} catch (err) {
		console.error("Health error:", err);
	}
}

async function loadSummary() {
	try {
		const s = await fetchJson(`/api/summary?${queryParams()}`);
		document.getElementById("kpi-total").textContent = s.total_flows.toLocaleString();
		document.getElementById("kpi-source").textContent = `Source: ${s.source_used}`;
		document.getElementById("kpi-anomalies").textContent = s.anomalous_flows.toLocaleString();
		document.getElementById("kpi-rate").textContent = `Anomaly rate: ${s.anomaly_rate}%`;
		document.getElementById("kpi-rule-alerts").textContent = s.rule_alert_count.toLocaleString();
		document.getElementById("kpi-normal").textContent = s.normal_flows.toLocaleString();
		document.getElementById("kpi-ips").textContent = `Src IPs: ${s.unique_src_ips} | Dst IPs: ${s.unique_dst_ips}`;

		document.getElementById("pcap-count").textContent = s.pcap_files.length
			? `${s.pcap_files.length} PCAP(s): ${s.pcap_files.join(", ")}`
			: "";

		const total = Math.max(s.total_flows, 1);
		const breakdown = [
			{ label: "Normal", value: s.detection_breakdown.Normal, cls: "ok" },
			{ label: "ML", value: s.detection_breakdown.ML, cls: "" },
			{ label: "Rule", value: s.detection_breakdown.Rule, cls: "warn" },
			{ label: "ML + Rule", value: s.detection_breakdown["ML + Rule"], cls: "purple" }
		].map((b) => ({
			...b,
			display: `${b.value.toLocaleString()} (${((b.value / total) * 100).toFixed(1)}%)`
		}));
		renderBarList("breakdown-bars", breakdown, (i) => i.cls);

		const protoEl = document.getElementById("protocol-pills");
		const protos = Object.entries(s.protocol_breakdown || {});
		protoEl.innerHTML = protos.length
			? protos.map(([name, cnt]) => `<span class="pill pill-muted mono">${esc(name)}: ${cnt}</span>`).join("")
			: `<span class="muted">No protocol data</span>`;

		renderHistogram(s.score_histogram);

		renderBarList(
			"top-sources",
			(s.top_anomalous_sources || []).map((x) => ({ label: x.ip, value: x.count })),
			() => "danger"
		);

		renderBarList(
			"top-ports",
			(s.top_dst_ports || []).map((x) => ({ label: `Port ${x.port}`, value: x.count })),
			() => "warn"
		);
	} catch (err) {
		console.error("Summary error:", err);
	}
}

async function loadAlerts() {
	try {
		const data = await fetchJson(`/api/alerts?${queryParams()}`);
		const badge = document.getElementById("alerts-badge");
		badge.textContent = `${data.count} alert${data.count === 1 ? "" : "s"}`;
		badge.className = `pill ${data.count > 0 ? "pill-warn" : "pill-ok"}`;

		const tbody = document.getElementById("alerts-tbody");
		if (!data.items.length) {
			tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No sliding-window rule alerts detected</td></tr>`;
			return;
		}
		tbody.innerHTML = data.items.map((a) => `
			<tr>
				<td><span class="pill pill-warn">${esc(a.rule_alert)}</span></td>
				<td class="mono">${esc(a.src_ip)}</td>
				<td class="mono">${esc(a.unique_dst_ports ?? "—")}</td>
				<td class="mono">${esc(a.unique_dst_ips ?? "—")}</td>
				<td class="mono">${esc(a.syn_only_count ?? "—")}</td>
				<td class="mono">${formatRatio(a.failed_connection_ratio)}</td>
				<td class="muted">${esc(a.pcap_file || a.timestamp || "—")}</td>
			</tr>
		`).join("");
	} catch (err) {
		console.error("Alerts error:", err);
	}
}

async function loadFlows() {
	try {
		const status = document.getElementById("filter-status").value;
		const detectionSource = document.getElementById("filter-source").value;
		const search = document.getElementById("filter-search").value;
		const [sortBy, sortDir] = document.getElementById("filter-sort").value.split(":");

		const qs = queryParams({
			status,
			detection_source: detectionSource,
			search,
			sort_by: sortBy,
			sort_dir: sortDir,
			page: state.page,
			per_page: state.perPage
		});

		const data = await fetchJson(`/api/flows?${qs}`);
		state.page = data.page;
		state.totalPages = data.total_pages;

		document.getElementById("flows-meta").textContent =
			`Showing ${data.items.length} of ${data.total.toLocaleString()} flows (source: ${data.source_used})`;
		document.getElementById("page-indicator").textContent = `Page ${data.page} / ${data.total_pages}`;
		document.getElementById("prev-page").disabled = data.page <= 1;
		document.getElementById("next-page").disabled = data.page >= data.total_pages;

		const tbody = document.getElementById("flows-tbody");
		if (!data.items.length) {
			tbody.innerHTML = `<tr><td colspan="10" class="empty-cell">No flows match the current filters</td></tr>`;
			return;
		}

		tbody.innerHTML = data.items.map((f) => `
			<tr>
				<td class="mono">${esc(f.src_ip)}:${esc(f.src_port)}</td>
				<td class="mono">${esc(f.dst_ip)}:${esc(f.dst_port)}</td>
				<td class="mono">${esc(PROTO_MAP[f.protocol] || f.protocol)}</td>
				<td class="mono">${esc(f.packet_count)}</td>
				<td class="mono">${formatBytes(f.total_bytes)}</td>
				<td class="mono">${f.duration !== null && f.duration !== undefined ? Number(f.duration).toFixed(2) + "s" : "—"}</td>
				<td class="mono">${formatScore(f.anomaly_score)}</td>
				<td>${statusPill(f.status)}</td>
				<td>${detectorPill(f.detection_source)}</td>
				<td>${f.rule_alert ? `<span class="pill pill-warn">${esc(f.rule_alert)}</span>` : `<span class="muted">—</span>`}</td>
			</tr>
		`).join("");
	} catch (err) {
		console.error("Flows error:", err);
	}
}

async function loadLogs() {
	try {
		const data = await fetchJson("/api/logs?limit=150");
		const box = document.getElementById("logs-box");
		box.textContent = data.lines.length
			? data.lines.join("\n")
			: "No alert log entries yet (logs/alerts.log is empty).";
	} catch (err) {
		console.error("Logs error:", err);
	}
}

async function loadConfig() {
	try {
		const cfg = await fetchJson("/api/config");
		const grid = document.getElementById("config-grid");
		grid.innerHTML = Object.entries(cfg).map(([section, values]) => {
			const rows = Object.entries(values).map(([k, v]) => `
				<div class="config-kv">
					<span class="muted">${esc(k)}</span>
					<span class="mono">${esc(v)}</span>
				</div>
			`).join("");
			return `<div class="config-section"><h3>${esc(section)}</h3>${rows}</div>`;
		}).join("");
	} catch (err) {
		console.error("Config error:", err);
	}
}

async function loadRuns() {
	try {
		const data = await fetchJson("/api/runs");
		const runSelect = document.getElementById("run-select");
		const runsStatus = document.getElementById("runs-status");
		const tbody = document.getElementById("runs-tbody");

		if (!data.available) {
			runSelect.classList.add("hidden");
			runsStatus.textContent = "PostgreSQL unavailable";
			tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">PostgreSQL is offline. Start Docker Compose to view SQL runs.</td></tr>`;
			return;
		}

		runsStatus.textContent = `${data.runs.length} recent run(s)`;
		if (data.runs.length) {
			runSelect.classList.remove("hidden");
			const prev = runSelect.value;
			runSelect.innerHTML = `<option value="">All Runs</option>` +
				data.runs.map((r) => `<option value="${r.id}">Run #${r.id} (${esc(r.mode)})</option>`).join("");
			runSelect.value = prev;
		}

		if (!data.runs.length) {
			tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No analysis runs recorded in PostgreSQL yet.</td></tr>`;
			return;
		}

		tbody.innerHTML = data.runs.map((r) => `
			<tr>
				<td class="mono">#${esc(r.id)}</td>
				<td><span class="pill pill-info">${esc(r.mode)}</span></td>
				<td class="mono">${esc(r.started_at)}</td>
				<td class="mono">${esc(r.flow_count)}</td>
				<td class="mono">${esc(r.alert_count)}</td>
				<td><button class="btn btn-secondary" onclick="selectRun('${r.id}')">Inspect</button></td>
			</tr>
		`).join("");
	} catch (err) {
		console.error("Runs error:", err);
	}
}

window.selectRun = function (runId) {
	state.source = "postgres";
	state.runId = String(runId);
	state.page = 1;
	document.getElementById("source-select").value = "postgres";
	document.getElementById("run-select").value = String(runId);
	switchTab("overview");
	refreshAll();
};

async function handleUpload(event) {
	event.preventDefault();
	const input = document.getElementById("pcap-file");
	const statusEl = document.getElementById("upload-status");
	const resultsEl = document.getElementById("upload-results");
	const btn = document.getElementById("analyze-btn");

	if (!input.files.length) return;

	const formData = new FormData();
	formData.append("file", input.files[0]);

	btn.disabled = true;
	btn.textContent = "Analyzing...";
	statusEl.className = "upload-status";
	statusEl.textContent = `Analyzing ${input.files[0].name}...`;

	try {
		const data = await fetchJson("/api/analyze", {
			method: "POST",
			body: formData
		});

		statusEl.textContent = `Completed analysis of ${data.filename}: ${data.summary.total_flows} flows extracted.`;
		resultsEl.classList.remove("hidden");

		document.getElementById("up-filename").textContent = data.filename;
		document.getElementById("up-total").textContent = `Total flows: ${data.summary.total_flows}`;
		document.getElementById("up-anomalies").textContent = data.summary.anomalous_flows;
		document.getElementById("up-rate").textContent = `Anomaly rate: ${data.summary.anomaly_rate}%`;
		document.getElementById("up-rule-alerts").textContent = data.rule_alerts.length;
		document.getElementById("up-normal").textContent = data.summary.normal_flows;

		const alertsBody = document.getElementById("up-alerts-tbody");
		alertsBody.innerHTML = data.rule_alerts.length
			? data.rule_alerts.map((a) => `
				<tr>
					<td><span class="pill pill-warn">${esc(a.rule_alert)}</span></td>
					<td class="mono">${esc(a.src_ip)}</td>
					<td class="mono">${esc(a.unique_dst_ports)}</td>
					<td class="mono">${esc(a.unique_dst_ips)}</td>
					<td class="mono">${esc(a.syn_only_count)}</td>
					<td class="mono">${formatRatio(a.failed_connection_ratio)}</td>
				</tr>
			`).join("")
			: `<tr><td colspan="6" class="empty-cell">No sliding-window rule alerts triggered</td></tr>`;

		const flowsBody = document.getElementById("up-flows-tbody");
		flowsBody.innerHTML = data.flows.length
			? data.flows.map((f) => `
				<tr>
					<td class="mono">${esc(f.src_ip)}:${esc(f.src_port)}</td>
					<td class="mono">${esc(f.dst_ip)}:${esc(f.dst_port)}</td>
					<td class="mono">${esc(f.packet_count)}</td>
					<td class="mono">${formatBytes(f.total_bytes)}</td>
					<td class="mono">${formatScore(f.anomaly_score)}</td>
					<td>${statusPill(f.status)}</td>
					<td>${detectorPill(f.detection_source)}</td>
					<td>${f.rule_alert ? `<span class="pill pill-warn">${esc(f.rule_alert)}</span>` : `<span class="muted">—</span>`}</td>
				</tr>
			`).join("")
			: `<tr><td colspan="8" class="empty-cell">No flows extracted</td></tr>`;
	} catch (err) {
		statusEl.className = "upload-status error";
		statusEl.textContent = err.message;
	} finally {
		btn.disabled = false;
		btn.textContent = "Analyze PCAP";
	}
}

function switchTab(tabName) {
	document.querySelectorAll(".tab").forEach((t) => {
		t.classList.toggle("active", t.dataset.tab === tabName);
	});
	document.querySelectorAll(".tab-panel").forEach((p) => {
		p.classList.toggle("active", p.id === `tab-${tabName}`);
	});
	if (tabName === "live") {
		loadLiveStatus();
	}
}

function formatUptime(sec) {
	const s = Number(sec || 0);
	const h = Math.floor(s / 3600);
	const m = Math.floor((s % 3600) / 60);
	const r = s % 60;
	if (h > 0) return `${h}h ${m}m ${r}s`;
	if (m > 0) return `${m}m ${r}s`;
	return `${r}s`;
}

function renderLiveTrafficChart(history) {
	const box = document.getElementById("live-traffic-chart");
	if (!history || !history.length) {
		box.innerHTML = `<div class="muted">Waiting for packets...</div>`;
		return;
	}

	const width = 900;
	const height = 190;
	const padL = 42;
	const padR = 14;
	const padT = 16;
	const padB = 28;
	const chartW = width - padL - padR;
	const chartH = height - padT - padB;
	const maxPps = Math.max(...history.map((p) => p.pps), 1);
	const slots = 60;
	const barW = chartW / slots;
	const offset = slots - history.length;

	const bars = history.map((point, i) => {
		const x = padL + (offset + i) * barW + 1.5;
		const h = (point.pps / maxPps) * chartH;
		const y = padT + chartH - h;
		const fill = point.alerts > 0 ? "#ef4444" : "#22c55e";
		return `
			<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(3, barW - 3).toFixed(1)}" height="${Math.max(2, h).toFixed(1)}" rx="2" fill="${fill}" opacity="0.88">
				<title>${point.time} — ${point.pps} pkt/s (${formatBytes(point.bps)}/s), alerts: ${point.alerts}</title>
			</rect>
		`;
	}).join("");

	const firstLabel = history[0].time;
	const lastLabel = history[history.length - 1].time;

	box.innerHTML = `
		<svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
			<line x1="${padL}" y1="${padT + chartH}" x2="${width - padR}" y2="${padT + chartH}" stroke="#262626" />
			${bars}
			<text x="4" y="${padT + 10}" fill="#8a8a8a" font-size="11" font-family="monospace">${maxPps}/s</text>
			<text x="${padL}" y="${height - 8}" fill="#8a8a8a" font-size="10" font-family="monospace">${firstLabel}</text>
			<text x="${width - padR}" y="${height - 8}" text-anchor="end" fill="#8a8a8a" font-size="10" font-family="monospace">${lastLabel}</text>
		</svg>
	`;
}

async function loadLiveInterfaces() {
	try {
		const data = await fetchJson("/api/live/interfaces");
		const select = document.getElementById("live-iface");
		select.innerHTML = data.interfaces.length
			? data.interfaces.map((iface) => `<option value="${esc(iface)}">${esc(iface)}</option>`).join("")
			: `<option value="">No interfaces found</option>`;

		const banner = document.getElementById("live-perm-banner");
		banner.classList.toggle("hidden", Boolean(data.is_root));
	} catch (err) {
		console.error("Interfaces error:", err);
	}
}

function syncLivePolling(running) {
	state.liveRunning = running;
	if (running && !state.liveTimer) {
		state.liveTimer = setInterval(loadLiveStatus, 1000);
	} else if (!running && state.liveTimer) {
		clearInterval(state.liveTimer);
		state.liveTimer = null;
	}
}

function renderLiveStatus(data) {
	syncLivePolling(Boolean(data.running));

	const dot = document.getElementById("live-tab-dot");
	dot.classList.toggle("active", Boolean(data.running));

	const badge = document.getElementById("live-badge");
	badge.textContent = data.running ? `LIVE · ${data.interface}` : "STOPPED";
	badge.className = `pill ${data.running ? "pill-ok" : "pill-muted"}`;

	const errBanner = document.getElementById("live-error-banner");
	if (data.error) {
		errBanner.textContent = data.error;
		errBanner.classList.remove("hidden");
	} else {
		errBanner.classList.add("hidden");
	}

	document.getElementById("live-start-btn").disabled = Boolean(data.running);
	document.getElementById("live-stop-btn").disabled = !data.running;
	document.getElementById("live-iface").disabled = Boolean(data.running);
	document.getElementById("live-timeout").disabled = Boolean(data.running);
	document.getElementById("live-use-sql").disabled = Boolean(data.running);

	document.getElementById("live-kpi-state").textContent = data.running ? "LIVE" : "STOPPED";
	document.getElementById("live-kpi-meta").textContent =
		`Interface: ${data.interface || "—"} | Uptime: ${formatUptime(data.uptime_seconds)}`;
	document.getElementById("live-kpi-pps").textContent = Number(data.current_pps || 0).toLocaleString();
	document.getElementById("live-kpi-bytes").textContent =
		`Total: ${Number(data.packets_captured || 0).toLocaleString()} pkts | ${formatBytes(data.current_bps)}/s`;
	document.getElementById("live-kpi-flows").textContent = Number(data.active_flows_count || 0).toLocaleString();
	document.getElementById("live-kpi-completed").textContent =
		`Completed: ${Number(data.completed_flows_count || 0).toLocaleString()} flows`;
	const totalAlerts = Number(data.rule_alerts_count || 0) + Number(data.anomalies_count || 0);
	document.getElementById("live-kpi-alerts").textContent = totalAlerts.toLocaleString();
	document.getElementById("live-kpi-ml").textContent =
		`Rule: ${data.rule_alerts_count || 0} | ML Anomalies: ${data.anomalies_count || 0}`;

	if (data.traffic_history && data.traffic_history.length) {
		renderLiveTrafficChart(data.traffic_history);
	}

	const alerts = data.recent_alerts || [];
	document.getElementById("live-alerts-count").textContent = String(alerts.length);
	const alertsBody = document.getElementById("live-alerts-tbody");
	alertsBody.innerHTML = alerts.length
		? alerts.map((a) => {
			const detail = a.alert_type === "ml"
				? `-> ${esc(a.dst_ip)}:${esc(a.dst_port)} (score ${formatScore(a.anomaly_score)})`
				: `ports=${esc(a.unique_dst_ports)} ips=${esc(a.unique_dst_ips)} syn=${esc(a.syn_only_count)} fail=${formatRatio(a.failed_connection_ratio)}`;
			const pillCls = a.alert_type === "ml" ? "pill-info" : "pill-warn";
			return `
				<tr>
					<td class="mono muted">${esc(a.time_str || "—")}</td>
					<td><span class="pill ${pillCls}">${esc(a.rule_alert)}</span></td>
					<td class="mono">${esc(a.src_ip)}</td>
					<td class="mono muted">${detail}</td>
				</tr>
			`;
		}).join("")
		: `<tr><td colspan="4" class="empty-cell">No live alerts yet</td></tr>`;

	const hosts = data.active_hosts || [];
	document.getElementById("live-hosts-count").textContent = `${hosts.length} host${hosts.length === 1 ? "" : "s"}`;
	const hostsBody = document.getElementById("live-hosts-tbody");
	hostsBody.innerHTML = hosts.length
		? hosts.map((h) => `
			<tr>
				<td class="mono">${esc(h.src_ip)}</td>
				<td class="mono">${esc(h.connection_attempt_count)}</td>
				<td class="mono">${esc(h.unique_dst_ports)}</td>
				<td class="mono">${esc(h.unique_dst_ips)}</td>
				<td class="mono">${esc(h.syn_only_count)}</td>
				<td class="mono">${formatRatio(h.failed_connection_ratio)}</td>
			</tr>
		`).join("")
		: `<tr><td colspan="6" class="empty-cell">No active hosts in sliding window</td></tr>`;

	const flows = data.recent_flows || [];
	const flowsBody = document.getElementById("live-flows-tbody");
	flowsBody.innerHTML = flows.length
		? flows.map((f) => `
			<tr>
				<td class="mono">${esc(f.src_ip)}:${esc(f.src_port)}</td>
				<td class="mono">${esc(f.dst_ip)}:${esc(f.dst_port)}</td>
				<td class="mono">${esc(f.packet_count)}</td>
				<td class="mono">${formatBytes(f.total_bytes)}</td>
				<td class="mono">${formatScore(f.anomaly_score)}</td>
				<td>${statusPill(f.status)}</td>
				<td>${detectorPill(f.detection_source)}</td>
				<td>${f.rule_alert ? `<span class="pill pill-warn">${esc(f.rule_alert)}</span>` : `<span class="muted">—</span>`}</td>
			</tr>
		`).join("")
		: `<tr><td colspan="8" class="empty-cell">No completed live flows yet</td></tr>`;
}

async function loadLiveStatus() {
	try {
		const data = await fetchJson("/api/live/status");
		renderLiveStatus(data);
	} catch (err) {
		console.error("Live status error:", err);
	}
}

async function startLiveCapture() {
	const iface = document.getElementById("live-iface").value;
	const timeout = Number(document.getElementById("live-timeout").value || 60);
	const useSql = document.getElementById("live-use-sql").checked;
	const errBanner = document.getElementById("live-error-banner");
	errBanner.classList.add("hidden");

	try {
		const data = await fetchJson("/api/live/start", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ interface: iface, timeout, use_sql: useSql })
		});
		renderLiveStatus(data);
	} catch (err) {
		errBanner.textContent = err.message;
		errBanner.classList.remove("hidden");
	}
}

async function stopLiveCapture() {
	try {
		const data = await fetchJson("/api/live/stop", { method: "POST" });
		renderLiveStatus(data);
		loadLogs();
	} catch (err) {
		console.error("Stop live error:", err);
	}
}

async function clearLiveCapture() {
	try {
		const data = await fetchJson("/api/live/clear", { method: "POST" });
		renderLiveStatus(data);
		document.getElementById("live-traffic-chart").innerHTML =
			`<div class="muted">Start live capture to view real-time traffic</div>`;
	} catch (err) {
		console.error("Clear live error:", err);
	}
}

async function refreshAll() {
	await Promise.all([
		loadHealth(),
		loadSummary(),
		loadAlerts(),
		loadFlows(),
		loadLogs(),
		loadRuns()
	]);
}

document.addEventListener("DOMContentLoaded", () => {
	document.querySelectorAll(".tab").forEach((btn) => {
		btn.addEventListener("click", () => switchTab(btn.dataset.tab));
	});

	document.getElementById("source-select").addEventListener("change", (e) => {
		state.source = e.target.value;
		if (state.source !== "postgres") {
			state.runId = "";
			document.getElementById("run-select").value = "";
		}
		state.page = 1;
		refreshAll();
	});

	document.getElementById("run-select").addEventListener("change", (e) => {
		state.runId = e.target.value;
		if (state.runId) {
			state.source = "postgres";
			document.getElementById("source-select").value = "postgres";
		}
		state.page = 1;
		refreshAll();
	});

	document.getElementById("refresh-btn").addEventListener("click", refreshAll);
	document.getElementById("refresh-logs-btn").addEventListener("click", loadLogs);

	document.getElementById("auto-refresh").addEventListener("change", (e) => {
		if (state.timer) {
			clearInterval(state.timer);
			state.timer = null;
		}
		if (e.target.checked) {
			state.timer = setInterval(refreshAll, 5000);
		}
	});

	document.getElementById("apply-filters-btn").addEventListener("click", () => {
		state.page = 1;
		loadFlows();
	});
	document.getElementById("filter-status").addEventListener("change", () => {
		state.page = 1;
		loadFlows();
	});
	document.getElementById("filter-source").addEventListener("change", () => {
		state.page = 1;
		loadFlows();
	});
	document.getElementById("filter-sort").addEventListener("change", () => {
		state.page = 1;
		loadFlows();
	});
	document.getElementById("filter-search").addEventListener("keydown", (e) => {
		if (e.key === "Enter") {
			state.page = 1;
			loadFlows();
		}
	});

	document.getElementById("prev-page").addEventListener("click", () => {
		if (state.page > 1) {
			state.page -= 1;
			loadFlows();
		}
	});
	document.getElementById("next-page").addEventListener("click", () => {
		if (state.page < state.totalPages) {
			state.page += 1;
			loadFlows();
		}
	});

	document.getElementById("upload-form").addEventListener("submit", handleUpload);
	document.getElementById("live-start-btn").addEventListener("click", startLiveCapture);
	document.getElementById("live-stop-btn").addEventListener("click", stopLiveCapture);
	document.getElementById("live-clear-btn").addEventListener("click", clearLiveCapture);

	loadConfig();
	loadLiveInterfaces();
	loadLiveStatus();
	refreshAll();
});
