#!/usr/bin/env bash
# Run the evaluation with the isolation flags.
# Usage: eval/run.sh build|fetch|probe|newdeps|fetch-deps|analyze|benign|report|arrivals [label]
#        eval/run.sh pypi-fetch|pypi-analyze|pypi-benign|pypi-report
#        eval/run.sh intent-fetch|intent-analyze|intent-benign|intent-report
#        eval/run.sh skills-fetch|skills-analyze|skills-report
#        eval/run.sh mcp-fetch|mcp-analyze|mcp-report
#
# Samples live only in the Docker volume `turncoat-eval` (inside Docker's Linux VM, never on the
# host filesystem). Phases that open samples run with no network, a read-only root and data
# volume, no capabilities, as a non-root user, with a noexec tmpfs for extraction.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE="${IMAGE:-turncoat-eval}"
VOLUME=turncoat-eval
mkdir -p eval/results
RESULTS="$(pwd)/eval/results"
# Git Bash on Windows rewrites Unix-looking arguments (/data, /tmp:...) into Windows paths.
# Turn that off, and hand Docker a Windows-style path for the one real host directory.
export MSYS_NO_PATHCONV=1
if command -v cygpath >/dev/null 2>&1; then
  RESULTS="$(cygpath -m "$RESULTS")"
fi

hardened=(
  --rm --read-only --cap-drop ALL --security-opt no-new-privileges
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=4g
)

case "${1:-}" in
  build)
    docker build -f eval/Dockerfile -t "$IMAGE" .
    ;;
  fetch)
    # Network on: downloads the encrypted samples and the clean baselines. Opens no sample.
    docker run "${hardened[@]}" -v "$VOLUME:/data" "$IMAGE" fetch
    ;;
  probe)
    docker run "${hardened[@]}" --network none -v "$VOLUME:/data:ro" "$IMAGE" probe "${2:-12}"
    ;;
  newdeps)
    # Opens samples: offline, read-only data. Writes names and ranges to eval/results.
    docker run "${hardened[@]}" --network none -v "$VOLUME:/data:ro" -v "$RESULTS:/out" "$IMAGE" newdeps
    ;;
  fetch-deps)
    # Network on: warms the cache with those dependencies. Opens no sample.
    docker run "${hardened[@]}" -v "$VOLUME:/data" -v "$RESULTS:/out:ro" "$IMAGE" fetch-deps
    ;;
  analyze)
    docker run "${hardened[@]}" --network none -v "$VOLUME:/data:ro" -v "$RESULTS:/out" "$IMAGE" analyze
    ;;
  benign)
    # Network on: clean registry versions only (false-alarm check). Opens no sample.
    docker run "${hardened[@]}" -v "$VOLUME:/data" -v "$RESULTS:/out" "$IMAGE" benign
    ;;
  report)
    docker run "${hardened[@]}" --network none -v "$RESULTS:/out" "$IMAGE" report
    ;;
  arrivals)
    # Network on: clean registry versions only, each diffed and inspected. Opens no sample.
    # ECO=npm (default: the benign phase's pairs) or crates (the 300 popular crates and the
    # command-line crates). Optional label: results go to arrivals-<eco>[-label].jsonl.
    eco="${ECO:-npm}"
    case "$eco" in
      npm) pairs=(/out/benign.jsonl) ;;
      crates) pairs=(/opt/eval/benign-crates-300.txt /opt/eval/benign-crates-bins.txt) ;;
      *) echo "ECO must be npm or crates" >&2; exit 2 ;;
    esac
    docker run "${hardened[@]}" -v "$VOLUME:/data" -v "$RESULTS:/out" \
      -e TURNCOAT_CACHE=/data/arrivals-cache -e THREADS="${THREADS:-4}" \
      --entrypoint python3 "$IMAGE" /opt/eval/harness_arrivals.py \
      turncoat "/out/arrivals-$eco${2:+-$2}.jsonl" "$eco" "${pairs[@]}"
    ;;
  pypi-fetch)
    # Network on: the encrypted PyPI samples and the clean baselines. Opens no sample.
    docker run "${hardened[@]}" -v "$VOLUME:/data" --entrypoint python3 "$IMAGE" /opt/eval/harness_pypi.py pypi-fetch
    ;;
  pypi-analyze)
    # Opens samples: offline, read-only data.
    docker run "${hardened[@]}" --network none -v "$VOLUME:/data:ro" -v "$RESULTS:/out" --entrypoint python3 "$IMAGE" /opt/eval/harness_pypi.py pypi-analyze
    ;;
  pypi-benign)
    # Network on: clean PyPI releases only. Opens no sample.
    docker run "${hardened[@]}" -v "$VOLUME:/data" -v "$RESULTS:/out" --entrypoint python3 "$IMAGE" /opt/eval/harness_pypi.py pypi-benign
    ;;
  pypi-report)
    docker run "${hardened[@]}" --network none -v "$RESULTS:/out" --entrypoint python3 "$IMAGE" /opt/eval/harness_pypi.py pypi-report
    ;;
  intent-fetch)
    # Network on: the encrypted first-release PyPI samples. Opens no sample.
    docker run "${hardened[@]}" -v "$VOLUME:/data" --entrypoint python3 "$IMAGE" /opt/eval/harness_intent.py intent-fetch
    ;;
  intent-analyze)
    # Opens samples: offline, read-only data.
    docker run "${hardened[@]}" --network none -v "$VOLUME:/data:ro" -v "$RESULTS:/out" --entrypoint python3 "$IMAGE" /opt/eval/harness_intent.py intent-analyze
    ;;
  intent-benign)
    # Network on: clean PyPI releases only. Opens no sample.
    docker run "${hardened[@]}" -v "$VOLUME:/data" -v "$RESULTS:/out" --entrypoint python3 "$IMAGE" /opt/eval/harness_intent.py intent-benign
    ;;
  intent-report)
    docker run "${hardened[@]}" --network none -v "$RESULTS:/out" --entrypoint python3 "$IMAGE" /opt/eval/harness_intent.py intent-report
    ;;
  skills-fetch|mcp-fetch)
    # Network on: the encrypted skill or MCP package samples. Opens no sample.
    docker run "${hardened[@]}" -v "$VOLUME:/data" --entrypoint python3 "$IMAGE" /opt/eval/harness_skills_intent.py "$1"
    ;;
  skills-analyze|mcp-analyze)
    # Opens samples: offline, read-only data.
    docker run "${hardened[@]}" --network none -v "$VOLUME:/data:ro" -v "$RESULTS:/out" --entrypoint python3 "$IMAGE" /opt/eval/harness_skills_intent.py "$1"
    ;;
  skills-report|mcp-report)
    docker run "${hardened[@]}" --network none -v "$RESULTS:/out" --entrypoint python3 "$IMAGE" /opt/eval/harness_skills_intent.py "$1"
    ;;
  *)
    echo "usage: $0 build|fetch|probe|newdeps|fetch-deps|analyze|benign|report|pypi-fetch|pypi-analyze|pypi-benign|pypi-report|intent-fetch|intent-analyze|intent-benign|intent-report|skills-fetch|skills-analyze|skills-report|mcp-fetch|mcp-analyze|mcp-report" >&2
    exit 2
    ;;
esac
