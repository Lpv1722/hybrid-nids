#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

HOST="127.0.0.1"
PORT="5000"
SKIP_DB=false
STOP_ONLY=false
DEBUG_FLAG=""

while [[ $# -gt 0 ]]; do
	case "$1" in
		--host)
			HOST="$2"
			shift 2
			;;
		--port)
			PORT="$2"
			shift 2
			;;
		--no-db)
			SKIP_DB=true
			shift
			;;
		--debug)
			DEBUG_FLAG="--debug"
			shift
			;;
		--stop)
			STOP_ONLY=true
			shift
			;;
		-h|--help)
			cat <<EOF
Usage: ./start.sh [OPTIONS]

Starts PostgreSQL (Docker Compose) and launches the Hybrid NIDS Flask Web Dashboard
with capture privileges enabled for the Live Monitor tab.

Options:
  --host HOST   Host to bind Flask server (default: 127.0.0.1)
  --port PORT   Port to bind Flask server (default: 5000)
  --no-db       Skip starting PostgreSQL container
  --debug       Run Flask in debug mode
  --stop        Stop PostgreSQL container and exit
  -h, --help    Show this help message
EOF
			exit 0
			;;
		*)
			echo "[ERROR] Unknown option: $1"
			echo "Run ./start.sh --help for usage."
			exit 1
			;;
	esac
done

run_privileged() {
	if [[ $EUID -eq 0 ]]; then
		"$@"
	else
		sudo "$@"
	fi
}

if [[ "$STOP_ONLY" == true ]]; then
	echo "[INFO] Stopping PostgreSQL container..."
	docker compose down
	echo "[INFO] Stopped."
	exit 0
fi

if [[ ! -x "$PROJECT_DIR/venv/bin/python" ]]; then
	echo "[ERROR] Virtual environment not found at $PROJECT_DIR/venv"
	echo "Create it first: python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt"
	exit 1
fi

if [[ "$SKIP_DB" == false ]]; then
	if [[ ! -f "$PROJECT_DIR/.env" ]]; then
		echo "[ERROR] .env file not found. Create it with: cp .env.example .env"
		exit 1
	fi

	if ! command -v docker >/dev/null 2>&1; then
		echo "[WARNING] Docker not installed. Continuing without PostgreSQL..."
	else
		if ! docker info >/dev/null 2>&1; then
			echo "[INFO] Starting Docker daemon..."
			run_privileged systemctl start docker || true
		fi

		echo "[INFO] Starting PostgreSQL (docker compose up -d)..."
		if docker compose up -d >/dev/null 2>&1 || run_privileged docker compose up -d; then
			echo -n "[INFO] Waiting for PostgreSQL to become ready"
			ready=false
			for _ in $(seq 1 20); do
				if docker exec nids-postgres pg_isready -U nids -d nids_db >/dev/null 2>&1 \
					|| run_privileged docker exec nids-postgres pg_isready -U nids -d nids_db >/dev/null 2>&1; then
					ready=true
					break
				fi
				echo -n "."
				sleep 1
			done
			echo ""
			if [[ "$ready" == true ]]; then
				echo "[OK] PostgreSQL is ready."
			else
				echo "[WARNING] PostgreSQL did not report ready within 20s; continuing anyway."
			fi
		else
			echo "[WARNING] Failed to start PostgreSQL; continuing with CSV fallback."
		fi
	fi
fi

mkdir -p "$PROJECT_DIR/logs"

echo "[INFO] Launching Hybrid NIDS Web Dashboard at http://${HOST}:${PORT}"
CMD=("$PROJECT_DIR/venv/bin/python" "$PROJECT_DIR/main.py" --mode web --host "$HOST" --port "$PORT")
if [[ -n "$DEBUG_FLAG" ]]; then
	CMD+=("$DEBUG_FLAG")
fi

if [[ $EUID -eq 0 ]]; then
	exec "${CMD[@]}"
else
	exec sudo "${CMD[@]}"
fi
