# Hybrid Network Intrusion Detection System

## Overview

An educational network intrusion detection system developed as a
personal portfolio project to demonstrate practical skills in
cybersecurity, network traffic analysis, and machine learning.

Built with Python, Scapy, Pandas, and Scikit-learn, the system combines
Isolation Forest with rule-based detection to identify suspicious
network activity in PCAP files and live network traffic.

## Features

- Offline PCAP analysis and live traffic monitoring
- Bidirectional network flow extraction and TCP handshake tracking
- Sliding-window host activity tracking (`HostActivityTracker`)
- Flow-based and host-based feature extraction (20 ML features)
- Hybrid machine learning (Isolation Forest) and rule-based detection
- Per-second sliding-window Port Scan, Host Scan, and SYN Flood detection in both live and offline modes
- PostgreSQL storage with automatic reconnection
- YAML-based configuration and automatic log rotation
- CLI reporting and CSV export

## Installation

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Model Training

Place benign PCAP files in `data/training/`.

Extract training features:

```bash
python src/processing/flow_extractor.py \
    --input data/training \
    --output data/training_flows.csv
```

Train the model:

```bash
python src/detection/train_model.py
```

The trained model is saved to `models/isolation_forest.joblib`.

## Usage

Activate the virtual environment:

```bash
source venv/bin/activate
```

### Offline mode

```bash
python main.py --mode offline
```

### Live mode

```bash
sudo venv/bin/python main.py --mode live --interface eth0
```

### Web dashboard (Flask)

Quick start (starts Docker/PostgreSQL + waits until healthy + launches Flask with Live Monitor privileges):

```bash
./start.sh
```

Stop PostgreSQL when finished:

```bash
./start.sh --stop
```

Or launch Flask manually:

```bash
sudo venv/bin/python main.py --mode web
```

Open `http://127.0.0.1:5000` in your browser to view:
- **Live Monitor**: Start/Stop real-time capture from the browser, 1-second packet-rate chart, active sliding-window hosts, and instant alerts (works even without PostgreSQL)
- **Overview**: Anomaly & flow KPI cards, score distribution, and top sources/ports
- **Flows & Anomalies**: Sliding-window rule alerts and searchable/filterable flow table
- **Analyze PCAP**: On-demand `.pcap` upload and instant analysis
- **Logs & Config**: Live alert logs (`logs/alerts.log`), PostgreSQL runs history, and active `config.yaml`

### Command-line arguments

| Argument | Description | Default |
|----------|-------------|---------|
| `--mode` | Analysis mode (`offline`, `live`, or `web`) | `offline` |
| `--interface` | Network interface for live capture | None |
| `--timeout` | Flow inactivity timeout in seconds | 60 |
| `--no-sql` | Disable PostgreSQL storage | Disabled |
| `--host` | Bind host for Flask web dashboard | `127.0.0.1` |
| `--port` | Bind port for Flask web dashboard | `5000` |
| `--debug` | Enable Flask debug mode | Disabled |
| `--help` | Display available arguments | — |

## Database Setup

The system uses PostgreSQL to store network flows, alerts,
and analysis history.

Create a configuration file and set your password:

```bash
cp .env.example .env
```

Start PostgreSQL:

```bash
docker compose up -d
```
## Configuration

Detection thresholds, flow timeouts, capture intervals,
database retry intervals, and log rotation settings
can be modified in `config.yaml`.

The database schema is initialized automatically on the first startup.

## Preliminary Results

### Offline PCAP Pipeline (`data/pcaps`)

| Metric | Result |
|---|---:|
| PCAP files analyzed | 2 |
| Total network flows | 2265 |
| Normal flows | 2073 |
| Flagged flows | 192 |
| Anomaly rate | 8.48% |
| Sliding-window rule alerts | 0 |

### Labeled Evaluation (`data/testing`: benign, port scan, host scan, SYN flood)

| Detector | Precision | Recall | F1-score | FPR |
|---|---:|---:|---:|---:|
| Isolation Forest (20 features) | 96.62% | 48.81% | 64.85% | 3.91% |
| Rule Engine (Sliding Window) | 100.00% | 100.00% | 100.00% | 0.00% |
| Hybrid Detection | 98.32% | 100.00% | 99.15% | 3.91% |

## Testing

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

## Training Dataset

The model was trained on publicly available network traffic
and locally collected benign traffic.

Public dataset: [Network traffic for machine learning classification](https://data.mendeley.com/datasets/5pmnkshffm/1)

## Limitations

- IPv4 support only
- Potential false positives
- Limited rule coverage
- No automatic recovery of alerts missed during database downtime
- Limited validation against labeled attack datasets

This project is intended for educational and demonstration purposes
and is not designed for production use.

## License

This project is licensed under the MIT License.
See [LICENSE](LICENSE) for details.
