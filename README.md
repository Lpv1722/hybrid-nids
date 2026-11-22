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
- Bidirectional network flow extraction
- Flow-based and host-based feature extraction
- Hybrid machine learning and rule-based detection
- Port Scan, Host Scan and SYN Flood detection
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

### Command-line arguments

| Argument | Description | Default |
|----------|-------------|---------|
| `--mode` | Analysis mode (`offline` or `live`) | `offline` |
| `--interface` | Network interface for live capture | None |
| `--timeout` | Flow inactivity timeout in seconds | 60 |
| `--no-sql` | Disable PostgreSQL storage | Disabled |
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

| Metric | Result |
|---|---:|
| PCAP files analyzed | 2 |
| Total network flows | 2265 |
| Normal flows | 1808 |
| Flagged flows | 457 |
| Anomaly rate | 20.18% |

### Detection Breakdown

| Detection source | Flagged flows |
|---|---:|
| Rule-based | 255 |
| Machine learning | 108 |
| ML + Rules | 94 |

These results demonstrate the complementary nature of
machine learning and rule-based detection.

The results are preliminary and do not represent validated
attack detection accuracy.

## Testing

```bash
python -m tests.test_flow_manager
python -m tests.test_rule_engine
python -m tests.test_detection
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
