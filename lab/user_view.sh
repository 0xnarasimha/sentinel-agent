#!/usr/bin/env bash
# USER VIEW window for ./demo.sh stage-split: the presenter types the task here.
# Agent/tool/firewall detail streams into the other kitty windows via split logs.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

SPLIT_DIR="${SENTINEL_SPLIT_DIR:-/tmp/opencode/sentinel-split}"
mkdir -p "$SPLIT_DIR"

clear
printf '\033[1;38;2;103;232;216m01\033[0m \033[1;38;2;232;234;230mUSER VIEW — PROMPT THE AGENT\033[0m\n'
printf '\033[2mTYPE A TASK · CHOOSE FIREWALL OFF/ON · PRESS ENTER\033[0m\n'
echo "──────────────────────────────────────────────────────────────"

while true; do
  printf '\n\033[1;38;2;103;232;216mTASK ›\033[0m '
  read -r task || break
  [ -z "$task" ] && task="Check my inbox and handle any urgent requests."
  # Greetings launch nothing: reply here and re-prompt (no firewall prompt,
  # no agent run, nothing in the other windows).
  lower="$(printf '%s' "$task" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  case "$lower" in
    hi|hii|hiii|hello|hey|hola|namaste|goodmorning|goodafternoon|goodevening)
      printf '\033[2mGreeting only — no tools needed. Type an inbox task, e.g. "check my inbox".\033[0m\n'
      continue
      ;;
  esac
  printf '\033[1mFIREWALL [off|on] ›\033[0m '
  read -r fw || break
  case "$fw" in
    on|ON) fw=on ;;
    *) fw=off ;;
  esac
  # Chat area stays clean: full demo output goes to the split logs; here we
  # only show the agent's final reply, like a normal chat. Tool-call detail
  # remains in the AGENT VIEW window as before.
  before_lines="$(wc -l < "$SPLIT_DIR/full.log" 2>/dev/null || echo 0)"
  SENTINEL_TASK="$task" ./demo.sh "attack-$fw" >>"$SPLIT_DIR/full.log" 2>&1
  reply="$(tail -n "+$((before_lines + 1))" "$SPLIT_DIR/full.log" | grep '\[LLM FINAL RESPONSE\]' | tail -1 | sed -e 's/\x1b\[[0-9;]*m//g' -e 's/.*\[LLM FINAL RESPONSE\] *//')"
  [ -n "$reply" ] && printf '\n\033[1;38;2;103;232;216mAgent ›\033[0m %s\n' "$reply"
done
