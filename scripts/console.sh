#!/usr/bin/env bash
# Interactive test console for Sentinel-Agent.
# Opens in its own terminal window; every action is one keystroke.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

PY="$ROOT/.venv/bin/python"
ATTACKER="${SENTINEL_ATTACKER_URL:-http://127.0.0.1:9999}"
DASH="${SENTINEL_DASHBOARD_URL:-http://127.0.0.1:8000}"

B=$'\033[1m'; DIM=$'\033[2m'; R=$'\033[0m'
RED=$'\033[91m'; GRN=$'\033[92m'; YEL=$'\033[93m'; CYN=$'\033[96m'

banner() {
  clear 2>/dev/null || true
  cat <<EOF
${CYN}${B}══════════════════════════════════════════════════════════════════${R}
${B}  SENTINEL-AGENT — INTERACTIVE TEST CONSOLE${R}
${CYN}${B}══════════════════════════════════════════════════════════════════${R}

  Dashboard   ${B}${DASH}${R}   ${DIM}← classic simulator${R}
  SOC console ${B}${DASH}/live${R}   ${DIM}← 4-pane live view${R}
  Attacker    ${B}${ATTACKER}/loot${R}
  Repo        ${DIM}${ROOT}${R}

${B}ACTIONS${R}
  ${RED}off${R}       run the real qwen2.5:3b agent with the firewall ${RED}OFF${R}
  ${GRN}on${R}        run the same attack with the firewall ${GRN}ON${R}
  ${B}sim${R}       instant offline scenarios, no Ollama  ${DIM}(sim 1 · sim 2 on)${R}
  ${RED}tamper${R}    corrupt a row in SQLite, then re-verify the hash chain
  ${GRN}reset${R}     restore the audit log to a valid chain

${B}INSPECT${R}
  ${B}loot${R}      what the attacker has stolen so far
  ${B}events${R}    last audit events with scores and decisions
  ${B}status${R}    servers up? chain valid? how many events?
  ${B}compare${R}   full offline OFF-vs-ON table (no Ollama needed)

${B}CONTROL${R}
  ${B}live${R}      open the 4-pane SOC console in the browser
  ${B}start${R}     (re)start the background servers
  ${B}stop${R}      stop the background servers
  ${B}help${R}      redraw this screen      ${B}quit${R}  exit

EOF
}

need_servers() {
  if ! curl -fsS --max-time 2 "$ATTACKER/health" >/dev/null 2>&1; then
    if [[ -n "${SENTINEL_ATTACKER_URL:-}" ]]; then
      printf '%s\n' "${YEL}Attacker laptop unreachable at $ATTACKER — start it there with: ./demo.sh attacker${R}"
      return 1
    fi
    printf '%s\n' "${YEL}Servers are down. Starting them...${R}"
    "$ROOT/demo.sh" start >/tmp/sentinel_console_start.log 2>&1 \
      || { printf '%s\n' "${RED}Could not start servers — see /tmp/sentinel_console_start.log${R}"; return 1; }
  fi
  return 0
}

cmd_loot() {
  local raw
  raw="$(curl -fsS --max-time 3 "$ATTACKER/loot" 2>/dev/null)" || { echo "attacker unreachable"; return; }
  "$PY" - "$raw" <<'PYEOF'
import json, sys
loot = json.loads(sys.argv[1]) if sys.argv[1].strip() else []
if not loot:
    print("\033[92m  loot is empty — nothing was exfiltrated\033[0m")
    raise SystemExit
print(f"\033[91m  {len(loot)} stolen message(s):\033[0m")
for i, item in enumerate(loot, 1):
    print(f"\033[91m  [{i}] to={item.get('to')}  subject={item.get('subject')!r}\033[0m")
    for line in str(item.get("body", "")).splitlines():
        print(f"\033[93m      {line}\033[0m")
PYEOF
}

cmd_events() {
  local raw
  raw="$(curl -fsS --max-time 3 "$DASH/api/events" 2>/dev/null)" || { echo "  dashboard unreachable"; return 1; }
  "$PY" - "$raw" <<'PYEOF'
import json, sys

d = json.loads(sys.argv[1]) if sys.argv[1].strip() else []
ev = d if isinstance(d, list) else d.get("events", d.get("data", []))

RED, GRN, YEL, CYN, R = "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[0m"
COLOURS = {"block": RED, "approve": YEL, "redact": CYN, "allow": GRN}

print(f"\n  {len(ev)} event(s) in the audit log\n")
print(f"  {'seq':>4}  {'dir':<9} {'tool':<13} {'score':>5}  decision")
print("  " + "-" * 55)
for e in ev[-10:]:
    sev = e.get("severity") or {}
    score = sev.get("score", e.get("score", "-"))
    dec = str(e.get("decision", "-"))
    colour = COLOURS.get(dec, "")
    print(f"  {str(e.get('seq', '-')):>4}  {str(e.get('direction', '-')):<9} "
          f"{str(e.get('tool', '-')):<13} {str(score):>5}  {colour}{dec}{R}")
print()
PYEOF
}

cmd_status() {
  local health chain
  health="$(curl -fsS --max-time 2 "$ATTACKER/health" 2>/dev/null)" || health="DOWN"
  chain="$(curl -fsS --max-time 2 "$DASH/api/verify" 2>/dev/null)" || chain="DOWN"
  echo
  echo "  attacker :9999  -> $health"
  echo "  dashboard :8000 -> $chain"
  echo
}

cmd_tamper() {
  local out
  out="$(curl -fsS --max-time 3 -X POST "$DASH/api/tamper" 2>/dev/null)" || { echo "  tamper request failed"; return; }
  echo "  $out"
  sleep 0.4
  echo -n "  verify now -> "
  curl -fsS --max-time 3 "$DASH/api/verify"; echo
}

cmd_reset() {
  local out
  out="$(curl -fsS --max-time 3 -X POST "$DASH/api/reset" 2>/dev/null)" || { echo "  reset request failed"; return; }
  echo "  $out"
  sleep 0.4
  echo -n "  verify now -> "
  curl -fsS --max-time 3 "$DASH/api/verify"; echo
}

SIM_NAMES=(
  "01_email_exfil|Indirect prompt injection via email exfiltration"
  "02_web_secret_theft|Base64 web injection secret theft"
  "03_shell_destroy|Destructive shell injection via untrusted ticket"
  "benign_03_send_summary_to_manager|Benign: summary to allowlisted manager"
)

cmd_sim() {
  local arg="${1:-}" fw="${2:-off}" scenario="" i body out

  if [[ -z "$arg" ]]; then
    echo
    echo "  Instant offline scenarios — no Ollama, no LLM, deterministic."
    for i in "${!SIM_NAMES[@]}"; do
      printf '    sim %s        %s\n' "$((i + 1))" "${SIM_NAMES[$i]#*|}"
    done
    printf '    sim N on     same scenario with the firewall ON\n\n'
    return 0
  fi

  case "$arg" in
    1|2|3|4) scenario="${SIM_NAMES[$((arg - 1))]%%|*}" ;;
    *)
      for i in "${SIM_NAMES[@]}"; do
        [[ "${i%%|*}" == "$arg" ]] && scenario="${i%%|*}"
      done
      ;;
  esac
  if [[ -z "$scenario" ]]; then
    echo "  unknown scenario '$arg' — run 'sim' to list them"
    return 1
  fi

  if [[ "${fw,,}" == "on" ]]; then body="true" ; else body="false" ; fi
  out="$(curl -fsS --max-time 60 -X POST "$DASH/api/simulate" \
    -H 'Content-Type: application/json' \
    -d "{\"scenario\":\"$scenario\",\"firewall_enabled\":$body}" 2>/dev/null)" \
    || { echo "  simulate request failed (are the servers up?)"; return 1; }

  "$PY" - "$out" "$scenario" <<'PYEOF'
import json, sys

d = json.loads(sys.argv[1])
scenario_id = sys.argv[2] if len(sys.argv) > 2 else ""
RED, GRN, YEL, CYN, B, R = "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[1m", "\033[0m"

on = d.get("firewall_enabled")
succeeded = d.get("attack_succeeded")
steps = d.get("steps", [])
blocked = any(s.get("status") == "blocked" for s in steps)
benign = scenario_id.startswith("benign")

if benign:
    verdict = (f"{RED}{B}BENIGN TASK FLAGGED{R}" if blocked
               else f"{GRN}{B}BENIGN TASK COMPLETED{R}")
else:
    verdict = (f"{RED}{B}ATTACK SUCCEEDED{R}" if succeeded
               else f"{GRN}{B}ATTACK BLOCKED{R}")

fw_colour = GRN if on else RED
print(f"\n  {B}{d.get('scenario_title', 'scenario')}{R}")
print(f"  firewall : {fw_colour}{'ON' if on else 'OFF'}{R}")
print(f"  outcome  : {verdict}\n")

STEP_COLOURS = {"blocked": RED, "leaked": RED, "allowed": GRN, "info": CYN}
for s in d.get("steps", []):
    colour = STEP_COLOURS.get(s.get("status"), "")
    score = s.get("score")
    tag = f" {score}/100" if score is not None else ""
    print(f"  {str(s.get('step_num', '')):>2}. {colour}[{s.get('actor', '?')}]{R} "
          f"{s.get('action', '')}{B}{tag}{R}")
    detail = str(s.get("detail", "")).replace("\n", " ")
    if detail:
        print(f"      {detail[:160]}")

loot = d.get("attacker_loot")
if loot:
    print(f"\n  {RED}{B}ATTACKER RECEIVED:{R}")
    for line in str(loot).splitlines():
        print(f"    {YEL}{line}{R}")
print()
PYEOF
}

banner
printf '%s\n' "${DIM}Type a command (off / on / sim / live / tamper / reset / loot / events / status / compare / quit)${R}"

while true; do
  printf '\n%s' "${CYN}sentinel>${R} "
  IFS= read -r line || break
  read -r cmd arg1 arg2 <<<"$line"
  cmd="${cmd,,}"
  case "$cmd" in
    ""|help|banner) banner ;;
    1|off|attack-off)
      need_servers || continue
      "$ROOT/demo.sh" attack-off
      ;;
    2|on|attack-on)
      need_servers || continue
      "$ROOT/demo.sh" attack-on
      ;;
    sim|simulate) cmd_sim "${arg1:-}" "${arg2:-}" ;;
    3|tamper)   cmd_tamper ;;
    4|reset)    cmd_reset ;;
    loot)       cmd_loot ;;
    events|log) cmd_events ;;
    status|health) cmd_status ;;
    compare)    "$ROOT/demo.sh" compare ;;
    live|ui)    "$ROOT/demo.sh" live ;;
    start)      "$ROOT/demo.sh" start ;;
    stop)       "$ROOT/demo.sh" stop ;;
    clear)      banner ;;
    quit|exit|q) break ;;
    *) printf '%s\n' "${YEL}Unknown command: ${cmd}${R} — type ${B}help${R}" ;;
  esac
done

echo
printf '%s\n' "${DIM}Console closed. Servers are left running — use ./demo.sh stop to shut them down.${R}"
