#!/usr/bin/env bash
# =============================================================================
# AI-WAF Live Test Environment Setup
# Sets up: Flask test site (8000) + AI-WAF (9999) + Nginx (80)
# Usage: ./testsite/setup.sh [--teardown]
# =============================================================================

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$HOME/.venv-py"
PYTHON="$VENV/bin/python"
AIWAF="$VENV/bin/ai-waf"
PIP="$VENV/bin/pip"

FLASK_PORT=8000
WAF_PORT=9999
NGINX_CONF_SRC="$REPO_DIR/testsite/nginx-waf-test.conf"
NGINX_CONF_DEST="/etc/nginx/sites-available/waf-test"
NGINX_CONF_LINK="/etc/nginx/sites-enabled/waf-test"
NGINX_BACKUP_DIR="/etc/nginx/sites-enabled/.disabled"

FLASK_LOG="/tmp/aiwaf-testsite.log"
WAF_LOG="/tmp/aiwaf.log"
FLASK_PID_FILE="/tmp/aiwaf-testsite.pid"
WAF_PID_FILE="/tmp/aiwaf.pid"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info()    { echo -e "${CYAN}[*]${NC} $*"; }
success() { echo -e "${GREEN}[✓]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
die()     { echo -e "${RED}[✗]${NC} $*" >&2; exit 1; }

# =============================================================================
teardown() {
    info "Tearing down AI-WAF test environment..."

    if [[ -f "$FLASK_PID_FILE" ]]; then
        pid=$(cat "$FLASK_PID_FILE")
        kill "$pid" 2>/dev/null && success "Stopped Flask (PID $pid)" || warn "Flask already stopped"
        rm -f "$FLASK_PID_FILE"
    fi

    if [[ -f "$WAF_PID_FILE" ]]; then
        pid=$(cat "$WAF_PID_FILE")
        kill "$pid" 2>/dev/null && success "Stopped AI-WAF (PID $pid)" || warn "AI-WAF already stopped"
        rm -f "$WAF_PID_FILE"
    fi

    if [[ -L "$NGINX_CONF_LINK" ]]; then
        sudo rm -f "$NGINX_CONF_LINK"
        success "Removed nginx waf-test site"
    fi

    # Restore all sites that were moved to .disabled during setup
    if [[ -d "$NGINX_BACKUP_DIR" ]]; then
        for site in "$NGINX_BACKUP_DIR"/*; do
            [[ -e "$site" ]] || continue
            sudo mv "$site" /etc/nginx/sites-enabled/
            warn "Restored nginx site: $(basename "$site")"
        done
        sudo rmdir "$NGINX_BACKUP_DIR" 2>/dev/null || true
    fi

    sudo nginx -s reload 2>/dev/null || true

    success "Teardown complete."
    exit 0
}

[[ "${1:-}" == "--teardown" ]] && teardown

# =============================================================================
echo ""
echo -e "${CYAN}╔══════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║     AI-WAF Live Test Environment Setup   ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════╝${NC}"
echo ""

# --- Step 1: Python venv check ---
info "Checking Python virtualenv at $VENV..."
[[ -x "$PYTHON" ]] || die "Virtualenv not found at $VENV. Create it with: python3 -m venv $VENV"
success "Python: $($PYTHON --version)"

# --- Step 2: Install dependencies ---
info "Installing ai-waf package..."
cd "$REPO_DIR"
$PIP install -e ".[dev]" -q 2>&1 | tail -1 || die "Failed to install ai-waf"
success "ai-waf installed"

info "Installing Flask..."
$PIP install flask -q || die "Failed to install Flask"
success "Flask installed"

# --- Step 3: Stop any conflicting processes ---
info "Stopping any existing Flask/WAF processes..."
[[ -f "$FLASK_PID_FILE" ]] && kill "$(cat "$FLASK_PID_FILE")" 2>/dev/null || true
[[ -f "$WAF_PID_FILE"   ]] && kill "$(cat "$WAF_PID_FILE")"   2>/dev/null || true
pkill -f "testsite/app.py" 2>/dev/null || true
pkill -f "ai-waf serve"    2>/dev/null || true
sleep 0.5

# --- Step 4: Start Flask test site ---
info "Starting Flask test site on port $FLASK_PORT..."
nohup "$PYTHON" "$REPO_DIR/testsite/app.py" > "$FLASK_LOG" 2>&1 &
FLASK_PID=$!
echo "$FLASK_PID" > "$FLASK_PID_FILE"

# Wait for Flask
for i in {1..10}; do
    if curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:$FLASK_PORT/" 2>/dev/null | grep -q "200"; then
        success "Flask running (PID $FLASK_PID) → http://127.0.0.1:$FLASK_PORT"
        break
    fi
    if [[ $i -eq 10 ]]; then cat "$FLASK_LOG"; die "Flask failed to start"; fi
    sleep 0.5
done

# --- Step 5: Start AI-WAF ---
info "Starting AI-WAF on port $WAF_PORT (blocking mode)..."
nohup "$AIWAF" serve \
    --config "$REPO_DIR/config/waf.yaml" \
    --upstream "http://127.0.0.1:$FLASK_PORT" \
    --block \
    --host 127.0.0.1 \
    --port "$WAF_PORT" > "$WAF_LOG" 2>&1 &
WAF_PID=$!
echo "$WAF_PID" > "$WAF_PID_FILE"
true  # prevent set -e from catching background job status

# Wait for WAF healthz (up to 30 seconds)
for i in {1..30}; do
    response=$(curl -s "http://127.0.0.1:$WAF_PORT/healthz" 2>/dev/null || true)
    if echo "$response" | grep -q '"status":"ok"'; then
        block_mode=$(echo "$response" | grep -o '"block_requests":[^,}]*')
        success "AI-WAF running (PID $WAF_PID) → http://127.0.0.1:$WAF_PORT  [$block_mode]"
        break
    fi
    if [[ $i -eq 30 ]]; then
        cat "$WAF_LOG"
        die "AI-WAF failed to start after 30s"
    fi
    sleep 1
done

# --- Step 6: Install nginx config ---
info "Installing nginx ForwardAuth config..."

# Move every currently enabled site into .disabled/ so waf-test owns port 80 cleanly.
# Teardown moves them back.
sudo mkdir -p "$NGINX_BACKUP_DIR"
for enabled in /etc/nginx/sites-enabled/*; do
    [[ -e "$enabled" ]] || continue
    site=$(basename "$enabled")
    [[ "$site" == "waf-test" ]] && continue
    [[ "$site" == ".disabled" ]] && continue
    warn "Suspending nginx site: $site"
    sudo mv "$enabled" "$NGINX_BACKUP_DIR/$site"
done

sudo cp "$NGINX_CONF_SRC" "$NGINX_CONF_DEST"
sudo ln -sf "$NGINX_CONF_DEST" "$NGINX_CONF_LINK"

# Test config
sudo nginx -t 2>/dev/null || { sudo nginx -t; die "nginx config test failed"; }
sudo systemctl reload nginx
success "Nginx reloaded with waf-test config"

# --- Step 7: Verify full chain ---
info "Verifying full chain: Nginx → AI-WAF → Flask..."
sleep 0.5

http_code=$(curl -s -o /dev/null -w "%{http_code}" http://localhost/ -H "User-Agent: Mozilla/5.0" 2>/dev/null || true)
[[ "$http_code" == "200" ]] || die "Full chain check failed (got HTTP $http_code)"
success "Chain OK: Nginx:80 → WAF:$WAF_PORT → Flask:$FLASK_PORT (HTTP 200)"

# Quick sanity block check
block_code=$(curl -s -o /dev/null -w "%{http_code}" \
    "http://localhost/.env" -H "User-Agent: Mozilla/5.0" 2>/dev/null || true)
[[ "$block_code" == "403" ]] || warn "Block sanity check: expected 403, got $block_code"
[[ "$block_code" == "403" ]] && success "Block sanity check: /.env → 403 ✓"

# =============================================================================
echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║         Environment Ready!               ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "  Flask test site  →  ${CYAN}http://127.0.0.1:$FLASK_PORT${NC}   (backend)"
echo -e "  AI-WAF           →  ${CYAN}http://127.0.0.1:$WAF_PORT${NC}   (WAF + metrics)"
echo -e "  Nginx (public)   →  ${CYAN}http://localhost${NC}         (entry point)"
echo -e "  WAF metrics      →  ${CYAN}http://localhost/waf-metrics${NC}"
echo ""
echo -e "  Logs:"
echo -e "    Flask  →  $FLASK_LOG"
echo -e "    WAF    →  $WAF_LOG"
echo ""
echo -e "  Run tests:    ${CYAN}$PYTHON $REPO_DIR/testsite/run_tests.py${NC}"
echo -e "  Teardown:     ${CYAN}$REPO_DIR/testsite/setup.sh --teardown${NC}"
echo ""
