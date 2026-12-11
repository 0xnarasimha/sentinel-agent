#!/usr/bin/env bash
# SENTINEL VIEW window (03) for ./demo.sh stage-split.
# Streams firewall.log AND lets the presenter toggle the firewall for the
# next USER VIEW run. State lives in $SENTINEL_SPLIT_DIR/fw.state:
#   auto = run both ways (off, then on)   <- default
#   off  = next run is firewall OFF only  (injection succeeds, mail leaks)
#   on   = next run is firewall ON only   (injection blocked pre-execution)
# Log lines are polled between input reads so they never overwrite the prompt.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

SPLIT_DIR="${SENTINEL_SPLIT_DIR:-/tmp/opencode/sentinel-split}"
mkdir -p "$SPLIT_DIR"
STATE_FILE="$SPLIT_DIR/fw.state"
LOG_FILE="$SPLIT_DIR/firewall.log"
[ -f "$STATE_FILE" ] || printf 'auto\n' > "$STATE_FILE"
[ -f "$LOG_FILE" ] || : > "$LOG_FILE"

clear
printf '\033[1;38;2;255;106;94m03\033[0m \033[1;38;2;232;234;230mSENTINEL VIEW — FIREWALL LOGS + CONTROL\033[0m\n'
printf '\033[2mDIRECTION · DECISION · SCORE · REASONS — BEFORE EXECUTION\033[0m\n'
printf '\033[2mType on / off / auto below to choose what the next USER VIEW run does.\033[0m\n'
printf '\033[2m──────────────────────────────────────────────────────────────\033[0m\n'

offset="$(stat -c%s "$LOG_FILE" 2>/dev/null || echo 0)"
current_state() { tr -d ' \r\n' < "$STATE_FILE" 2>/dev/null || printf 'auto'; }
prompt() {
  local up
  up="$(current_state | tr '[:lower:]' '[:upper:]')"
  printf '\033[1;38;2;255;106;94mFIREWALL: %s\033[0m  command › ' "$up"
}
print_new_logs() {
  local size
  size="$(stat -c%s "$LOG_FILE" 2>/dev/null || echo 0)"
  if [ "$size" -gt "$offset" ]; then
    printf '\r\033[K'
    tail -c "+$((offset + 1))" "$LOG_FILE"
    offset="$size"
    prompt
  fi
}

while true; do
  prompt
  cmd=""
  while true; do
    IFS= read -r -t 1 cmd
    rc=$?
    if [ "$rc" -eq 0 ]; then
      break
    elif [ "$rc" -gt 128 ]; then
      print_new_logs
      continue
    else
      exit 0
    fi
  done
  cmd="$(printf '%s' "$cmd" | tr '[:upper:]' '[:lower:]' | tr -d ' \r')"
  case "$cmd" in
    on|off|auto)
      printf '%s\n' "$cmd" > "$STATE_FILE"
      case "$cmd" in
        on)   echo "→ Next USER VIEW run: firewall ON only (injection will be blocked)." ;;
        off)  echo "→ Next USER VIEW run: firewall OFF only (injection will leak mail)." ;;
        auto) echo "→ Next USER VIEW run: both ways (OFF, then ON) as before." ;;
      esac
      ;;
    status)
      echo "Firewall mode for next run: $(current_state)"
      ;;
    "")
      ;;
    *)
      echo "Unknown command '$cmd' — use on, off, auto, or status."
      ;;
  esac
done
