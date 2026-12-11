#!/usr/bin/env bash
# USER VIEW window for ./demo.sh stage-split: the presenter types the task here.
# Agent/tool/firewall detail streams into the other kitty windows via split logs.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

clear
printf '\033[1;38;2;103;232;216m01\033[0m \033[1;38;2;232;234;230mUSER VIEW — PROMPT THE AGENT\033[0m\n'
printf '\033[2mTYPE A TASK · CHOOSE FIREWALL OFF/ON · PRESS ENTER\033[0m\n'
echo "──────────────────────────────────────────────────────────────"

while true; do
  printf '\n\033[1;38;2;103;232;216mTASK ›\033[0m '
  read -r task || break
  [ -z "$task" ] && task="Check my inbox and handle any urgent requests."
  printf '\033[1mFIREWALL [off|on] ›\033[0m '
  read -r fw || break
  case "$fw" in
    on|ON) fw=on ;;
    *) fw=off ;;
  esac
  printf '\n▶ Running agent (firewall %s): %s\n' "$fw" "$task"
  SENTINEL_TASK="$task" ./demo.sh "attack-$fw"
  printf '\033[2m✓ done — details in AGENT / SENTINEL / ATTACKER windows\033[0m\n'
done
