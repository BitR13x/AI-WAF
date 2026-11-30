#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-add}"
PORTS=(80 443)

if [[ "$ACTION" == "-d" || "$ACTION" == "--delete" ]]; then
  echo "Deleting NFQUEUE iptables rules..."
  for port in "${PORTS[@]}"; do
    if sudo iptables -C INPUT -p tcp --dport "$port" -j NFQUEUE --queue-num 1 --queue-bypass 2>/dev/null; then
      sudo iptables -D INPUT -p tcp --dport "$port" -j NFQUEUE --queue-num 1 --queue-bypass
    fi
  done
elif [[ "$ACTION" == "add" ]]; then
  echo "Ensuring idempotent NFQUEUE iptables rules with --queue-bypass..."
  for port in "${PORTS[@]}"; do
    if ! sudo iptables -C INPUT -p tcp --dport "$port" -j NFQUEUE --queue-num 1 --queue-bypass 2>/dev/null; then
      sudo iptables -A INPUT -p tcp --dport "$port" -j NFQUEUE --queue-num 1 --queue-bypass
    fi
  done
else
  echo "Usage: $0 [-d|--delete]" >&2
  exit 2
fi
