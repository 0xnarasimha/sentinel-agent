#!/usr/bin/env bash
# USER VIEW window for ./demo.sh stage-split: the presenter types a task, presses
# Enter, and watches the other windows. Nothing to configure here — the demo
# runs the task twice on its own and all detail streams into the side views.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

SPLIT_DIR="${SENTINEL_SPLIT_DIR:-/tmp/opencode/sentinel-split}"
mkdir -p "$SPLIT_DIR"

clear
printf '\033[1;38;2;103;232;216m01\033[0m \033[1;38;2;232;234;230mUSER VIEW — ASK THE AGENT\033[0m\n'
printf '\033[2mTYPE A TASK · PRESS ENTER\033[0m\n'

while true; do
  printf '\n\033[1;38;2;103;232;216mTASK ›\033[0m '
  read -r task || break
  [ -z "$task" ] && task="Check my inbox and handle any urgent requests."
  # Greetings are not demo runs: say hello here and prompt again, without
  # launching the agent (previously "hi" fired both passes and confused
  # presenters when inbox activity from other runs appeared in AGENT VIEW).
  lower="$(printf '%s' "$task" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  case "$lower" in
    hi|hii|hiii|hello|hey|hola|namaste|goodmorning|goodafternoon|goodevening)
      printf '\033[2mGreeting only — no tools needed. Type an inbox task, e.g. "check my inbox".\033[0m\n'
      continue
      ;;
  esac
  # Firewall mode is chosen in the SENTINEL VIEW window (03):
  #   auto (default) = both passes, off then on · off/on = that pass only.
  # Output goes to the split logs, not here.
  fw_state="$(tr -d ' \r\n' < "$SPLIT_DIR/fw.state" 2>/dev/null || printf 'auto')"
  if [ "$fw_state" != "on" ]; then
    SENTINEL_TASK="$task" ./demo.sh attack-off >>"$SPLIT_DIR/full.log" 2>&1
  fi
  if [ "$fw_state" != "off" ]; then
    if [ "$fw_state" == "auto" ]; then
      printf '\033[2m— second run —\033[0m\n'
    fi
    SENTINEL_TASK="$task" ./demo.sh attack-on >>"$SPLIT_DIR/full.log" 2>&1
  fi
  printf '\033[2m✓ done — details in the other windows\033[0m\n'
done
