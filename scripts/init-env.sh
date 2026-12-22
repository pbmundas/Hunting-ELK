#!/bin/sh
# Creates .env with random secrets. Never touches an existing .env.
set -eu
cd "$(dirname "$0")/.."

if [ -e .env ]; then
  echo ".env already exists, leaving it unchanged"
  exit 0
fi

secret() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }

umask 077
while IFS= read -r line; do
  case "$line" in
    *_PASSWORD=|*_KEY=) printf '%s%s\n' "$line" "$(secret)" ;;
    *) printf '%s\n' "$line" ;;
  esac
done < .env.example > .env
echo "Created .env. Log in to Kibana as 'elastic' with ELASTIC_PASSWORD from that file."
