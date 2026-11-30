#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RULES_DIR="${AI_WAF_RULES_DIR:-${REPO_ROOT}/rules}"
NFT_TABLE="${AI_WAF_NFT_TABLE:-ai_waf}"

DRY_RUN=false
DELETE_MODE=false

usage() {
  cat <<'EOF'
Usage: deploy/sync_nftables.sh [--rules-dir DIR] [--dry-run] [-d|--delete]

Atomically synchronize AI-WAF IP whitelist and blacklist sets into Linux nftables
(`table inet ai_waf`). Host firewall filtering complements the L7 AI-WAF HTTP proxy.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rules-dir)
      RULES_DIR="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    -d|--delete)
      DELETE_MODE=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

run_nft() {
  if [[ "$DRY_RUN" == "true" ]]; then
    cat
    return 0
  fi
  if [[ $EUID -ne 0 ]]; then
    sudo nft -f -
  else
    nft -f -
  fi
}

if [[ "$DELETE_MODE" == "true" ]]; then
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "delete table inet ${NFT_TABLE}"
    exit 0
  fi
  if [[ $EUID -ne 0 ]]; then
    sudo nft list table inet "${NFT_TABLE}" >/dev/null 2>&1 && sudo nft delete table inet "${NFT_TABLE}" || true
  else
    nft list table inet "${NFT_TABLE}" >/dev/null 2>&1 && nft delete table inet "${NFT_TABLE}" || true
  fi
  exit 0
fi

extract_ipv4_entries() {
  local file_path="$1"
  if [[ ! -f "$file_path" ]]; then
    return 0
  fi
  grep -Ev '^[[:space:]]*(#|$)' "$file_path" \
    | sed -E 's/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//' \
    | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$' \
    | sort -u || true
}

join_csv() {
  local first=true
  local item
  for item in "$@"; do
    if [[ "$first" == "true" ]]; then
      printf '%s' "$item"
      first=false
    else
      printf ', %s' "$item"
    fi
  done
}

WHITELIST_FILE="${RULES_DIR}/whitelist.txt"
BLACKLIST_FILE="${RULES_DIR}/blacklist/compromised-ips.txt"

mapfile -t WHITELIST_IPS < <(extract_ipv4_entries "$WHITELIST_FILE")
mapfile -t BLACKLIST_IPS < <(extract_ipv4_entries "$BLACKLIST_FILE")

{
  cat <<EOF
table inet ${NFT_TABLE} {
  set whitelist_v4 {
    type ipv4_addr
    flags interval
    auto-merge;
  }

  set blacklist_v4 {
    type ipv4_addr
    flags interval
    auto-merge;
  }

  chain input {
    type filter hook input priority 0; policy accept;
  }
}
flush chain inet ${NFT_TABLE} input
flush set inet ${NFT_TABLE} whitelist_v4
flush set inet ${NFT_TABLE} blacklist_v4
add rule inet ${NFT_TABLE} input ip saddr @whitelist_v4 accept
add rule inet ${NFT_TABLE} input ip saddr @blacklist_v4 drop
EOF

  if [[ ${#WHITELIST_IPS[@]} -gt 0 ]]; then
    printf 'add element inet %s whitelist_v4 { %s }\n' "${NFT_TABLE}" "$(join_csv "${WHITELIST_IPS[@]}")"
  fi
  if [[ ${#BLACKLIST_IPS[@]} -gt 0 ]]; then
    printf 'add element inet %s blacklist_v4 { %s }\n' "${NFT_TABLE}" "$(join_csv "${BLACKLIST_IPS[@]}")"
  fi
} | run_nft
