#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

for command_name in go node npm; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    printf 'Error: required command "%s" is not installed or not on PATH.\n' "$command_name" >&2
    exit 1
  fi
done

node -e '
  const [major, minor] = process.versions.node.split(".").map(Number);
  if (major < 22 || (major === 22 && minor < 12)) {
    console.error(`Node.js 22.12+ is required; found ${process.versions.node}.`);
    process.exit(1);
  }
'

printf 'Installing frontend dependencies...\n'
npm ci --prefix frontend

printf 'Building dashboard assets...\n'
npm run build --prefix frontend

printf 'Downloading Go modules...\n'
go mod download

mkdir -p bin
printf 'Building NetTrace...\n'
go build -trimpath -o bin/nettrace .

printf '\nBuild complete. Run the application with:\n  ./bin/nettrace\n'
printf 'Dashboard: http://127.0.0.1:8080\n'
