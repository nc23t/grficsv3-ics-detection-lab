#!/usr/bin/env bash
# lab.sh: one-command control for the GRFICSv3 detection lab.
#
# Usage:
#   scripts/lab.sh setup-key        store your Anthropic API key once (hidden prompt)
#   scripts/lab.sh up [--no-browser]  start every layer, skipping ones already running
#   scripts/lab.sh status           read-only health report (no sudo, unless DOCKER="sudo docker")
#   scripts/lab.sh logs             follow Suricata's human-readable alert log
#   scripts/lab.sh down [--keep-containers]   stop everything in reverse order
#   scripts/lab.sh sync             pull from GitHub, update packages, check rules and unpushed work
#
# Layers, in dependency order:
#   1. Simulation  (Docker containers)
#   2. Detection   (Suricata on the physical NIC)
#   3. Enrichment  (ics_alert_pipeline.py, Flask on localhost)
#   4. Presentation (dashboard.html, opened as a local file)
#
# Nothing here hardcodes a home or project path: the repo root comes from this
# script's own location, and every setting below can be overridden with an
# environment variable or the optional config file.

set -euo pipefail

# ─── CONFIG ──────────────────────────────────────────────────────────────────
# Load order (later wins): built-in defaults below < environment variables <
# machines/<hostname>/lab.conf (in the repo, synced) < ~/.config/grficsv3/lab.conf
# (private, this machine only). Keep secrets out of the repo file.

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONF_DIR="${LAB_CONF_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/grficsv3}"
STATE_DIR="${LAB_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/grficsv3}"
MACHINE="${LAB_MACHINE:-$(hostname -s)}"
MACHINE_CONF="$LAB_ROOT/machines/$MACHINE/lab.conf"

# Both files are sourced before the defaults below are applied.
LOADED_CONFS=()
for _conf in "$MACHINE_CONF" "$CONF_DIR/lab.conf"; do
    if [[ -f "$_conf" ]]; then
        # shellcheck disable=SC1090
        . "$_conf"
        LOADED_CONFS+=("$_conf")
    fi
done
unset _conf

LAB_IFACE="${LAB_IFACE:-eno1}"                       # physical NIC (macvlan parent)
# Per-machine settings. The defaults are the macvlan/eno1 setup; a bridge
# setup (e.g. Wi-Fi-only laptop) overrides them in lab.conf. See README.
LAB_IFACES="${LAB_IFACES:-$LAB_IFACE}"               # every interface Suricata captures on
SURICATA_ARGS="${SURICATA_ARGS:--i $LAB_IFACE}"      # capture args (bridges: --af-packet, ifaces from suricata.yaml)
DOCKER="${DOCKER:-docker}"                           # "sudo docker" if your user is not in the docker group
GRFICS_DIR="${GRFICS_DIR:-$LAB_ROOT}"                # folder holding GRFICSv3's docker-compose.yml
PYTHON="${PYTHON:-python3}"                          # interpreter for the pipeline (e.g. a venv's python)
MODBUS_READ_MODE="${MODBUS_READ_MODE:-docker}"       # passed to the pipeline: docker | host
MODBUS_READ_SOURCE_IP="${MODBUS_READ_SOURCE_IP:-}"   # passed to the pipeline: host's ICS address in host mode
ALERT_GROUP_BY="${ALERT_GROUP_BY:-flow}"             # passed to the pipeline: flow | tuple
SURICATA_CONF="${SURICATA_CONF:-/etc/suricata/suricata.yaml}"
DEPLOYED_RULES="${DEPLOYED_RULES:-/etc/suricata/rules/local.rules}"   # the copy Suricata loads
SURICATA_PIDFILE="${SURICATA_PIDFILE:-/run/suricata-lab.pid}"
EVE_LOG="${EVE_LOG:-/var/log/suricata/eve.json}"
FAST_LOG="${FAST_LOG:-/var/log/suricata/fast.log}"
PIPELINE_PORT="${PIPELINE_PORT:-5000}"
KEY_FILE="${LAB_KEY_FILE:-$CONF_DIR/env}"            # holds ANTHROPIC_API_KEY, mode 600
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-120}"              # seconds to wait for containers
REQUIRED_CONTAINERS=(simulation plc HMI EWS router)  # caldera is not required

PIPELINE_LOG="$STATE_DIR/pipeline.log"
PIPELINE_PID="$STATE_DIR/pipeline.pid"
STATUS_URL="http://127.0.0.1:${PIPELINE_PORT}/status"

# ─── HELPERS ─────────────────────────────────────────────────────────────────

RESULTS=()      # summary lines printed at the end of `up`
FAILED=0

say()  { printf '[*] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { printf '[x] %s\n' "$*" >&2; exit 1; }
record() { RESULTS+=("$1"); }
fail()   { FAILED=1; record "$1"; warn "$1"; }

# docker compose v2 is a plugin ("docker compose"); v1 is a separate binary.
# $DOCKER is left unquoted on purpose so "sudo docker" splits into two words.
compose() {
    # shellcheck disable=SC2086
    if $DOCKER compose version >/dev/null 2>&1; then
        $DOCKER compose -f "$GRFICS_DIR/docker-compose.yml" "$@"
    else
        $DOCKER-compose -f "$GRFICS_DIR/docker-compose.yml" "$@"
    fi
}

container_health() {
    # Prints the health status, or the run state for containers with no healthcheck.
    # shellcheck disable=SC2086
    $DOCKER inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
        "$1" 2>/dev/null || echo "missing"
}

suricata_pids() {
    # A process named Suricata-Main is not enough: the packaged systemd unit
    # also runs under this name, often bound to a placeholder interface like
    # eth0, and a container's own Suricata (e.g. the router's) shows up in the
    # host's process list too. Only print host instances started with our
    # capture args.
    local pid
    for pid in $(pgrep -x Suricata-Main 2>/dev/null); do
        grep -q 'docker-' "/proc/$pid/cgroup" 2>/dev/null && continue
        if tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q -- "$SURICATA_ARGS"; then
            echo "$pid"
        fi
    done
}

suricata_running() {
    [[ -n "$(suricata_pids)" ]]
}

pipeline_running() {
    # -f (fail on HTTP errors) and -s (silent), -m 2 caps the wait at 2 seconds.
    curl -fsm 2 "$STATUS_URL" >/dev/null 2>&1
}

pid_alive() {
    [[ -n "${1:-}" && -d "/proc/$1" ]]
}

# ─── setup-key ───────────────────────────────────────────────────────────────

cmd_setup_key() {
    if [[ -f "$KEY_FILE" ]]; then
        read -rp "A key file already exists. Overwrite it? [y/N] " answer
        [[ "$answer" =~ ^[Yy]$ ]] || die "Left the existing key file untouched."
    fi

    # -r keeps backslashes literal, -s hides typing so the key never shows on screen
    # or in scrollback. The value is never passed as an argument, so it stays out of
    # shell history and the process list.
    read -rsp "Paste your Anthropic API key (input hidden): " key
    printf '\n'
    [[ -n "$key" ]] || die "No key entered."
    [[ "$key" == sk-ant-* ]] || die "That does not look like an Anthropic key (expected an sk-ant- prefix). Nothing saved."

    umask 077   # new files get mode 600, new directories mode 700
    mkdir -p "$CONF_DIR"
    printf "ANTHROPIC_API_KEY='%s'\n" "$key" > "$KEY_FILE"
    chmod 600 "$KEY_FILE"
    unset key
    say "Saved to the private config folder (mode 600). The key is never stored in the repo."
}

# ─── up ──────────────────────────────────────────────────────────────────────

preflight() {
    command -v docker >/dev/null || die "docker not found on PATH."
    # shellcheck disable=SC2086
    $DOCKER info >/dev/null 2>&1 || die "Cannot talk to Docker (is the daemon up? Is your user in the docker group, or DOCKER=\"sudo docker\" set in lab.conf?)."
    [[ -f "$GRFICS_DIR/docker-compose.yml" ]] || die "No docker-compose.yml in $GRFICS_DIR. Set GRFICS_DIR in lab.conf."
    local mods="flask flask_cors anthropic"
    [[ "$MODBUS_READ_MODE" == "host" ]] && mods+=" pymodbus"
    "$PYTHON" -c "import ${mods// /, }" 2>/dev/null || die "Missing Python packages for $PYTHON. Run: $PYTHON -m pip install -r $LAB_ROOT/requirements.txt"
    # Capture interfaces are checked in start_suricata, not here: Docker bridges
    # (br-ics/br-dmz) only exist once the containers are up.

    [[ -f "$KEY_FILE" ]] || die "No API key file. Run: scripts/lab.sh setup-key"
    local mode
    mode="$(stat -c '%a' "$KEY_FILE")"
    [[ "$mode" == "600" ]] || die "Key file permissions are $mode, expected 600. Run: chmod 600 on the key file."
    grep -q '^ANTHROPIC_API_KEY=' "$KEY_FILE" || die "Key file does not define ANTHROPIC_API_KEY."
}

start_sudo_keepalive() {
    say "Sudo is needed for Suricata. Enter your password once."
    sudo -v                       # -v refreshes the cached credentials (prompts if needed)
    # Refresh every 50s so the cache does not expire while containers boot.
    ( while true; do sudo -n true; sleep 50; kill -0 "$$" 2>/dev/null || exit; done ) &
    KEEPALIVE_PID=$!
    trap 'kill "$KEEPALIVE_PID" 2>/dev/null || true' EXIT
}

start_containers() {
    mkdir -p "$STATE_DIR"
    local compose_log="$STATE_DIR/compose.log" compose_ok=1
    say "Starting containers (detached, output in $compose_log)..."
    # Keep Docker's own output so a failure is diagnosable. A non-zero exit does not
    # stop us: an optional container (caldera) can fail or start slowly while the
    # required ones are fine, so the real test is the health check below.
    compose up -d >"$compose_log" 2>&1 || compose_ok=0
    if (( ! compose_ok )); then
        warn "docker compose reported an error; last lines:"
        tail -n 8 "$compose_log" >&2
    fi

    say "Waiting up to ${HEALTH_TIMEOUT}s for containers to report healthy..."
    local deadline=$((SECONDS + HEALTH_TIMEOUT)) pending c s
    while (( SECONDS < deadline )); do
        pending=()
        for c in "${REQUIRED_CONTAINERS[@]}"; do
            s="$(container_health "$c")"
            [[ "$s" == "healthy" ]] || pending+=("$c=$s")
        done
        if (( ${#pending[@]} == 0 )); then
            if (( compose_ok )); then
                record "containers : up and healthy (${REQUIRED_CONTAINERS[*]})"
            else
                record "containers : required ones healthy, but compose reported an error (see $compose_log; caldera is optional, now: $(container_health caldera))"
            fi
            return 0
        fi
        sleep 3
    done
    fail "containers : not healthy after ${HEALTH_TIMEOUT}s (${pending[*]}). Try: docker restart simulation"
    return 1
}

start_suricata() {
    if suricata_running; then
        record "suricata   : already running (skipped)"
        return 0
    fi

    local ifc
    for ifc in $LAB_IFACES; do
        if ! ip link show "$ifc" >/dev/null 2>&1; then
            fail "suricata   : interface '$ifc' not found (set LAB_IFACE or LAB_IFACES in lab.conf)"
            return 1
        fi
    done

    # The packaged systemd unit captures on the interface named in suricata.yaml
    # (often a placeholder like eth0), so it can sit in a restart loop and compete
    # with our capture on the real NIC. Stop it for this session (runtime only).
    case "$(systemctl is-active suricata 2>/dev/null || true)" in
        active|activating)
            say "Stopping the system suricata service (it is not bound to $LAB_IFACES)..."
            sudo systemctl stop suricata || true
            ;;
    esac

    say "Starting Suricata on $LAB_IFACES..."
    # -D daemonizes so no terminal is held, -c is the config, SURICATA_ARGS picks
    # the capture interface(s), --pidfile lets `down` stop exactly this instance.
    # shellcheck disable=SC2086
    if ! sudo suricata -c "$SURICATA_CONF" $SURICATA_ARGS -D --pidfile "$SURICATA_PIDFILE" >/dev/null 2>&1; then
        fail "suricata   : failed to start (validate with: sudo suricata -T -c $SURICATA_CONF -v)"
        return 1
    fi

    # Rule loading takes a few seconds; the daemon exits early on a bad config.
    local i
    for i in $(seq 1 15); do
        suricata_running && break
        sleep 1
    done
    sleep 2
    if suricata_running; then
        record "suricata   : running on $LAB_IFACES"
    else
        fail "suricata   : exited during startup (validate with: sudo suricata -T -c $SURICATA_CONF -v)"
        return 1
    fi
}

start_pipeline() {
    if pipeline_running; then
        record "pipeline   : already running (skipped)"
        return 0
    fi

    mkdir -p "$STATE_DIR"
    say "Starting the AI pipeline (log: $PIPELINE_LOG)..."
    # The key is loaded inside this subshell only, so it never enters this script's
    # environment, argv, or shell history. nohup keeps the pipeline alive if the
    # terminal is closed.
    (
        set -a                      # export everything the key file defines
        # shellcheck disable=SC1090
        . "$KEY_FILE"
        set +a
        export MODBUS_READ_MODE MODBUS_READ_SOURCE_IP ALERT_GROUP_BY
        export SURICATA_IFACES="$LAB_IFACES"
        cd "$LAB_ROOT"
        exec nohup "$PYTHON" ics_alert_pipeline.py >>"$PIPELINE_LOG" 2>&1
    ) &
    echo $! > "$PIPELINE_PID"

    local i
    for i in $(seq 1 20); do
        if curl -fsm 2 "$STATUS_URL" 2>/dev/null | grep -q '"api_connected": *true'; then
            record "pipeline   : running, Claude connected (http://127.0.0.1:${PIPELINE_PORT}/status)"
            return 0
        fi
        sleep 1
    done
    fail "pipeline   : did not report a Claude connection (see $PIPELINE_LOG)"
    return 1
}

open_dashboard() {
    # The dashboard is a local file that polls the API; it is not served on the
    # pipeline port, so open the file itself.
    if command -v xdg-open >/dev/null; then
        xdg-open "$LAB_ROOT/dashboard.html" >/dev/null 2>&1 &
        record "dashboard  : opened dashboard.html in your browser"
    else
        record "dashboard  : xdg-open not found; open dashboard.html manually"
    fi
}

cmd_up() {
    local open_browser=1
    [[ "${1:-}" == "--no-browser" ]] && open_browser=0

    # sudo first, so a DOCKER="sudo docker" preflight check does not prompt
    # with its output hidden.
    start_sudo_keepalive
    preflight

    start_containers || true
    start_suricata   || true
    start_pipeline   || true
    (( open_browser )) && open_dashboard

    printf '\n=== lab summary ===\n'
    printf '%s\n' "${RESULTS[@]}"
    printf '\nFollow alerts:  scripts/lab.sh logs\nHealth check:   scripts/lab.sh status\n'
    (( FAILED == 0 )) || { warn "One or more layers failed. See the messages above."; exit 1; }
}

# ─── sync ────────────────────────────────────────────────────────────────────

cmd_sync() {
    cd "$LAB_ROOT"
    say "Machine '$MACHINE', config: ${LOADED_CONFS[*]:-none (built-in defaults)}"

    # 1. Pull. Refuse with local edits so a pull never mixes into unfinished work.
    if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
        git status --short --untracked-files=no
        die "Uncommitted changes (above). Commit and push them, or stash them, then sync again."
    fi
    local before after
    before="$(git rev-parse HEAD)"
    git pull --ff-only --quiet || die "Pull failed. Both machines have new commits or the network is down; run: git status"
    after="$(git rev-parse HEAD)"

    if [[ "$before" == "$after" ]]; then
        say "Already up to date with GitHub."
    else
        say "Pulled:"
        git --no-pager log --oneline "$before..$after"

        # 2. Python packages, only when requirements.txt changed.
        if ! git diff --quiet "$before" "$after" -- requirements.txt; then
            say "requirements.txt changed, installing with $PYTHON..."
            "$PYTHON" -m pip install -q -r requirements.txt \
                || warn "pip failed. Run it by hand: $PYTHON -m pip install -r requirements.txt"
        fi

        # A running pipeline keeps the old code until restarted.
        if ! git diff --quiet "$before" "$after" -- ics_alert_pipeline.py && pipeline_running; then
            warn "ics_alert_pipeline.py changed. Restart it: scripts/lab.sh down --keep-containers && scripts/lab.sh up"
        fi
    fi

    # 3. Rules: Suricata loads its own copy, not the repo file.
    local same=""
    if [[ -r "$DEPLOYED_RULES" ]]; then
        cmp -s local.rules "$DEPLOYED_RULES" && same=1 || same=0
    elif sudo -n true 2>/dev/null; then          # only if sudo is already cached, never prompts
        sudo cmp -s local.rules "$DEPLOYED_RULES" && same=1 || same=0
    fi
    case "$same" in
        1) say "local.rules matches $DEPLOYED_RULES." ;;
        0) warn "local.rules differs from $DEPLOYED_RULES. Deploy it and reload Suricata's rules:"
           warn "  sudo install -m 640 -o suricata -g suricata local.rules $DEPLOYED_RULES && sudo kill -USR2 \$(cat $SURICATA_PIDFILE)" ;;
        *) say "Could not compare local.rules (needs sudo). Check with: sudo diff local.rules $DEPLOYED_RULES" ;;
    esac

    # 4. Work not yet on GitHub.
    local ahead
    ahead="$(git rev-list --count '@{u}..HEAD')"
    if (( ahead > 0 )); then
        warn "$ahead local commit(s) not pushed yet. Push them: git push"
    fi
    if [[ -n "$(git status --porcelain)" ]]; then
        say "Untracked files present (git status). Commit them if they belong in the repo."
    fi
}

# ─── status (read-only, no sudo) ─────────────────────────────────────────────

cmd_status() {
    local c s
    printf 'Containers:\n'
    for c in "${REQUIRED_CONTAINERS[@]}"; do
        printf '  %-11s %s\n' "$c" "$(container_health "$c")"
    done

    printf 'Suricata:\n'
    if suricata_running; then printf '  running\n'; else printf '  NOT running\n'; fi

    if [[ -r "$EVE_LOG" ]]; then
        s=$(( $(date +%s) - $(stat -c %Y "$EVE_LOG") ))
        printf '  eve.json last written %ss ago\n' "$s"
    else
        printf '  eve.json not readable without sudo (skipped)\n'
    fi

    printf 'Pipeline:\n'
    if pipeline_running; then
        curl -fsm 2 "$STATUS_URL"; printf '\n'
    else
        printf '  NOT running\n'
    fi
}

# ─── logs ────────────────────────────────────────────────────────────────────

cmd_logs() {
    # tail prints the end of a file, -f follows it as new lines arrive, sudo is
    # needed because Suricata's logs are root-owned.
    exec sudo tail -f "$FAST_LOG"
}

# ─── down ────────────────────────────────────────────────────────────────────

cmd_down() {
    local keep=0
    [[ "${1:-}" == "--keep-containers" ]] && keep=1

    # Reverse of startup: presentation is just a browser tab, so start at the pipeline.
    if [[ -f "$PIPELINE_PID" ]] && pid_alive "$(cat "$PIPELINE_PID")"; then
        say "Stopping pipeline..."
        kill "$(cat "$PIPELINE_PID")" 2>/dev/null || true
    elif pipeline_running; then
        say "Stopping pipeline (started outside this script)..."
        pkill -f ics_alert_pipeline.py || true
    fi
    rm -f "$PIPELINE_PID"

    if suricata_running; then
        say "Stopping Suricata (sudo)..."
        if [[ -r "$SURICATA_PIDFILE" ]]; then
            sudo kill "$(cat "$SURICATA_PIDFILE")" || true
        else
            # Fallback: match only our own invocation (see suricata_pids), so a
            # broken systemd instance on another interface is left alone.
            # shellcheck disable=SC2046
            sudo kill $(suricata_pids) || true
        fi
    fi

    if (( keep )); then
        say "Leaving containers running (--keep-containers)."
    else
        say "Stopping containers..."
        compose down
    fi
    say "Done."
}

# ─── dispatch ────────────────────────────────────────────────────────────────

case "${1:-}" in
    setup-key) cmd_setup_key ;;
    up)        shift; cmd_up "$@" ;;
    status)    cmd_status ;;
    logs)      cmd_logs ;;
    down)      shift; cmd_down "$@" ;;
    sync)      cmd_sync ;;
    *)
        sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
        exit 1
        ;;
esac
