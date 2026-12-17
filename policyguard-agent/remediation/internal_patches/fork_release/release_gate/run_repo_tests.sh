#!/usr/bin/env bash
# Generic post-backport test gate for an internal fork checkout.
# Run from the repository root. Tune the detected commands per repo if needed.
set -euo pipefail

log() { printf '[policyguard-ci] %s\n' "$*"; }

if [ -f pom.xml ]; then
  log "detected Maven"
  if [ -x ./mvnw ]; then ./mvnw -B -ntp test; else mvn -B -ntp test; fi
elif [ -f build.gradle ] || [ -f build.gradle.kts ]; then
  log "detected Gradle"
  if [ -x ./gradlew ]; then ./gradlew test; else gradle test; fi
elif [ -f package.json ]; then
  log "detected npm"
  npm ci || npm install
  npm test --if-present
elif [ -f pyproject.toml ] || [ -f setup.py ] || [ -f requirements.txt ]; then
  log "detected Python"
  python -m pip install --upgrade pip
  if [ -f pyproject.toml ] || [ -f setup.py ]; then
    python -m pip install -e . || true
  elif [ -f requirements.txt ]; then
    python -m pip install -r requirements.txt || true
  fi
  python -m pip install pytest
  python -m pytest -q
elif [ -f composer.json ]; then
  log "detected PHP composer"
  composer install --no-interaction
  vendor/bin/phpunit
elif ls ./*.sln ./*.csproj >/dev/null 2>&1; then
  log "detected .NET"
  dotnet test
else
  log "no supported build system found"
  exit 2
fi

if command -v syft >/dev/null 2>&1; then
  log "generating SBOM"
  syft dir:. -o cyclonedx-json=sbom.cdx.json
else
  log "syft not installed; SBOM step skipped"
fi
log "done"
