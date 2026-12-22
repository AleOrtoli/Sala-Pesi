#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

docker compose up -d
docker ps

bash scripts/03_*.sh

export MSYS_NO_PATHCONV=1
set -a
source .env.app
set +a
python run.py