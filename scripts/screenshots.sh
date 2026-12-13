#!/bin/sh
# Regenerates the README screenshots (docs/screenshots/*.png) from fictional
# demo data: TestScreenshots writes the pages, scripts/screenshots.js renders
# them. Needs Go, Node.js and Playwright with Chromium
# (npm install --no-save playwright && npx playwright install chromium).
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
SCREENSHOT_DIR="$tmp" go test ./internal/server/ -run '^TestScreenshots$' -count=1
node scripts/screenshots.js "$tmp" docs/screenshots
