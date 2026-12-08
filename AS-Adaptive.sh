#!/usr/bin/env bash
# AS-Adaptive - traffic-aware live network tuner for AS-BBR.
#
# Samples traffic and resource usage every 5 minutes (systemd timer or cron)
# and adjusts a small, bounded set of network sysctls to match the current
# load. Changes are applied live with sysctl -w, so no reboot is needed, and
# are persisted to /etc/sysctl.d/99-as-adaptive.conf for the next boot.
#
# Scale-up happens on the first busy sample; scale-down only after
# IDLE_STREAK_TO_LOWER consecutive idle samples, so values never flap.
#
# Modes:
#   AS-Adaptive.sh --once [--force] [--dry-run]   sample and adjust (from the timer)
#   AS-Adaptive.sh --install                     copy to /usr/local/sbin and enable the 5-min timer
#   AS-Adaptive.sh --uninstall                   remove the timer, keep the current sysctl values
#   AS-Adaptive.sh --status                     current values, last sample, recent decisions
#   AS-Adaptive.sh --restore                    put the baseline values back
#
# Requires root. Tested on Debian/Ubuntu; any Linux with bash 4+, /proc and sysctl.

set -Eeuo pipefail
export LC_ALL=C

VERSION="1.0.0"

STATE_DIR="${AS_ADAPTIVE_STATE_DIR:-/etc/as-adaptive}"
STATE_FILE="$STATE_DIR/state.conf"
BASELINE_FILE="$STATE_DIR/baseline.conf"
SYSCTL_CONF="${AS_ADAPTIVE_SYSCTL_CONF:-/etc/sysctl.d/99-as-adaptive.conf}"
LOG_FILE="${AS_ADAPTIVE_LOG_FILE:-/var/log/as-adaptive.log}"
LOCK_FILE="${AS_ADAPTIVE_LOCK_FILE:-/run/lock/as-adaptive.lock}"
INSTALL_PATH="${AS_ADAPTIVE_INSTALL_PATH:-/usr/local/sbin/AS-Adaptive.sh}"
TIMER_NAME="as-adaptive"
CRON_FILE="/etc/cron.d/as-adaptive"

# --- tuning policy -----------------------------------------------------------

MIN_SAMPLE_INTERVAL=60          # ignore runs closer than this (unless --force)
IDLE_STREAK_TO_LOWER=6          # 6 x 5 min = 30 min of idle before shrinking
BUSY_UTIL_PCT=${AS_ADAPTIVE_BUSY_UTIL_PCT:-50}   # link utilization that counts as busy
IDLE_UTIL_PCT=${AS_ADAPTIVE_IDLE_UTIL_PCT:-10}   # link utilization below which a sample is idle
BUSY_RATE_FALLBACK=${AS_ADAPTIVE_BUSY_RATE:-10485760}  # 10 MiB/s when the link speed is unknown
IDLE_RATE_FALLBACK=${AS_ADAPTIVE_IDLE_RATE:-1048576}   # 1 MiB/s when the link speed is unknown
MEM_PRESSURE_AVAIL_PCT=15       # low MemAvailable blocks every raise
RETRANS_PRESSURE_PCT=2          # retransmitted segments / sent segments
CONNTRACK_PRESSURE_PCT=80

RAISE_STEP_PCT=25               # one step up per sample
LOWER_STEP_PCT=10               # one step down per sample

MAX_BACKLOG=262144
MAX_SOMAXCONN=65535
MAX_SYN_BACKLOG=262144
MAX_TXQUEUELEN=40000
MAX_BUFFER_CAP=$((64 * 1024 * 1024)) # 64 MiB cap for rmem/wmem

# sysctls this tool owns. Others are never touched.
MANAGED_KEYS=(
    net.core.netdev_max_backlog
    net.core.somaxconn
    net.ipv4.tcp_max_syn_backlog
    net.core.rmem_max
    net.core.wmem_max
    net.ipv4.tcp_rmem
    net.ipv4.tcp_wmem
    net.ipv4.tcp_mem
)

DRY_RUN=0
FORCE=0

# --- helpers -----------------------------------------------------------------

if [[ -t 1 ]]; then
    C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
    C_BLUE=$'\033[34m'; C_BOLD=$'\033[1m'; C_RESET=$'\033[0m'
else
    C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_BOLD=""; C_RESET=""
fi

log() {
    local level="$1"; shift
    local color="$C_BLUE" line
    case "$level" in
        WARN) color="$C_YELLOW" ;;
        ERROR) color="$C_RED" ;;
        OK|CHANGE) color="$C_GREEN" ;;
    esac
    line="[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $*"
    printf '%s%s%s\n' "$color" "$line" "$C_RESET" >&2
    printf '%s\n' "$line" >> "$LOG_FILE" 2>/dev/null || true
}

die() { log ERROR "$*"; exit 1; }

need_root() {
    [[ ${EUID:-$(id -u)} -eq 0 ]] || die "run as root (sudo)."
}

ensure_dirs() {
    mkdir -p "$STATE_DIR" "$(dirname "$LOG_FILE")" "$(dirname "$LOCK_FILE")"
    chmod 700 "$STATE_DIR" 2>/dev/null || true
    touch "$LOG_FILE"
    chmod 640 "$LOG_FILE" 2>/dev/null || true
}

acquire_lock() {
    exec 9>"$LOCK_FILE"
    flock -n 9 || { log INFO "another AS-Adaptive run is active; skipping."; exit 0; }
}

valid_int() { [[ "${1:-}" =~ ^-?[0-9]+$ ]]; }

clamp() { # value min max
    local v=$1 lo=$2 hi=$3
    (( v < lo )) && v=$lo
    (( v > hi )) && v=$hi
    echo "$v"
}

pct_of() { # value total
    local v=$1 t=$2
    (( t > 0 )) || { echo 0; return; }
    echo $(( v * 100 / t ))
}

human_rate() { # bytes per second
    local r=$1
    if (( r >= 1048576 )); then printf '%d.%d MiB/s' $(( r / 1048576 )) $(( r % 1048576 * 10 / 1048576 ))
    elif (( r >= 1024 )); then printf '%d KiB/s' $(( r / 1024 ))
    else printf '%d B/s' "$r"; fi
}

# --- state -------------------------------------------------------------------

declare -A S=()

load_state() {
    S=()
    [[ -f $STATE_FILE ]] || return 0
    local k v
    while IFS='=' read -r k v; do
        [[ -n $k ]] || continue
        S["$k"]="$v"
    done < "$STATE_FILE"
}

save_state() {
    local k
    {
        for k in "${!S[@]}"; do
            printf '%s=%s\n' "$k" "${S[$k]}"
        done
    } | sort > "$STATE_FILE.tmp"
    mv "$STATE_FILE.tmp" "$STATE_FILE"
}

declare -A BASE=()

load_baseline() {
    BASE=()
    [[ -f $BASELINE_FILE ]] || return 0
    local k v
    while IFS='=' read -r k v; do
        [[ -n $k ]] || continue
        BASE["$k"]="$v"
    done < "$BASELINE_FILE"
}

save_baseline() {
    local k
    {
        for k in "${!BASE[@]}"; do
            printf '%s=%s\n' "$k" "${BASE[$k]}"
        done
    } | sort > "$BASELINE_FILE"
}

# --- sysctl ------------------------------------------------------------------

sysctl_get() { sysctl -n "$1" 2>/dev/null | tr -s ' \t' ' ' | sed 's/^ //;s/ $//' || true; }

# Track applied values so they can be persisted and later restored.
declare -A APPLIED=()

sysctl_set() { # key value
    local key="$1" value="$2" cur
    cur=$(sysctl_get "$key")
    [[ "$cur" == "$value" ]] && return 0
    if (( DRY_RUN )); then
        log INFO "[dry-run] would set $key: '$cur' -> '$value'"
        return 0
    fi
    if sysctl -w "$key=$value" >/dev/null 2>&1; then
        APPLIED["$key"]="$value"
        log CHANGE "$key: '$cur' -> '$value'"
        return 0
    fi
    log WARN "could not set $key to '$value' (kernel refused); keeping '$cur'"
    return 1
}

persist_sysctls() {
    (( DRY_RUN )) && return 0
    [[ ${#APPLIED[@]} -gt 0 ]] || return 0
    local k
    {
        echo "# Generated by AS-Adaptive on $(date '+%Y-%m-%d %H:%M:%S')"
        echo "# Bounded, load-driven values. Safe to delete; 'AS-Adaptive.sh --restore' reverts."
        for k in "${!APPLIED[@]}"; do
            printf '%s = %s\n' "$k" "${APPLIED[$k]}"
        done
    } | sort > "$SYSCTL_CONF"
    log INFO "persisted ${#APPLIED[@]} value(s) to $SYSCTL_CONF"
}

# --- sampling ----------------------------------------------------------------

IFACE=""
M_RX_BPS=0 M_TX_BPS=0 M_RATE_BPS=0 M_UTIL_PCT=-1
M_LOAD1=0 M_CORES=1 M_AVAIL_PCT=100
M_RETRANS_PCT=0 M_OVERFLOWS=0 M_DROPS=0
M_CT_PCT=0 M_TCP_MEM_PCT=0
M_ELAPSED=0
STATUS_BUSY=0 STATUS_IDLE=0

detect_iface() {
    IFACE=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
    if [[ -z $IFACE ]]; then
        local n
        for n in /sys/class/net/*; do
            n=${n##*/}
            [[ $n == lo ]] && continue
            IFACE=$n
            break
        done
    fi
}

read_u64() { # file
    local v=""
    [[ -r $1 ]] && read -r v < "$1" || true
    valid_int "${v:-}" && echo "$v" || echo 0
}

gather_metrics() {
    local now rx tx rxp txp retrans outsegs overflows drops
    now=$(date +%s)

    M_CORES=$(nproc 2>/dev/null || echo 1)
    local load_raw
    read -r load_raw _ < /proc/loadavg
    # "0.48" -> 48; the 10# prefix stops bash from treating the leading 0 as octal
    M_LOAD1=$(( 10#${load_raw//./} ))

    local mem_total mem_avail
    mem_total=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
    mem_avail=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
    M_AVAIL_PCT=$(pct_of "$mem_avail" "$mem_total")

    rx=$(read_u64 "/sys/class/net/$IFACE/statistics/rx_bytes")
    tx=$(read_u64 "/sys/class/net/$IFACE/statistics/tx_bytes")
    rxp=$(read_u64 "/sys/class/net/$IFACE/statistics/rx_packets")
    txp=$(read_u64 "/sys/class/net/$IFACE/statistics/tx_packets")
    : "${rxp:-0}" "${txp:-0}"

    local snmp
    snmp=$(awk '/^Tcp:/ {print $13, $14}' /proc/net/snmp 2>/dev/null | tail -1 || true)
    read -r outsegs retrans <<<"${snmp:-0 0}"

    # /proc/net/netstat has a header line then a values line for each block
    local tcp_ext
    tcp_ext=$(awk '
        /^TcpExt:/ && !hdr { for (i = 2; i <= NF; i++) h[i] = $i; hdr = 1; next }
        /^TcpExt:/ && hdr { for (i = 2; i <= NF; i++) { if (h[i] == "ListenOverflows") o = $i; if (h[i] == "ListenDrops") d = $i }; print o+0, d+0; exit }
    ' /proc/net/netstat 2>/dev/null || true)
    read -r overflows drops <<<"${tcp_ext:-0 0}"

    M_CT_PCT=0
    if [[ -r /proc/sys/net/netfilter/nf_conntrack_max && -r /proc/sys/net/netfilter/nf_conntrack_count ]]; then
        M_CT_PCT=$(pct_of "$(read_u64 /proc/sys/net/netfilter/nf_conntrack_count)" \
            "$(read_u64 /proc/sys/net/netfilter/nf_conntrack_max)")
    fi

    local tcp_cur tcp_hi
    tcp_cur=$(awk '/^TCP: / {print $9}' /proc/net/sockstat 2>/dev/null || echo 0)
    tcp_hi=$(sysctl_get net.ipv4.tcp_mem)
    tcp_hi=${tcp_hi##* }
    M_TCP_MEM_PCT=$(pct_of "${tcp_cur:-0}" "${tcp_hi:-0}")

    M_RX_BPS=0 M_TX_BPS=0 M_RATE_BPS=0 M_UTIL_PCT=-1 M_ELAPSED=0 M_RETRANS_PCT=0
    M_OVERFLOWS=0 M_DROPS=0
    local last_ts=${S[last_ts]:-} last_rx=${S[last_rx]:-} last_tx=${S[last_tx]:-}
    local last_segs=${S[last_segs]:-} last_retrans=${S[last_retrans]:-}
    local last_over=${S[last_over]:-} last_drop=${S[last_drop]:-}
    if valid_int "$last_ts" && valid_int "$last_rx" && valid_int "$last_tx" \
        && (( rx >= last_rx && tx >= last_tx )); then
        M_ELAPSED=$(( now - last_ts ))
        if (( M_ELAPSED > 0 )); then
            M_RX_BPS=$(( (rx - last_rx) / M_ELAPSED ))
            M_TX_BPS=$(( (tx - last_tx) / M_ELAPSED ))
            M_RATE_BPS=$(( M_RX_BPS + M_TX_BPS ))
            local speed
            speed=$(read_u64 "/sys/class/net/$IFACE/speed")   # Mbps, 0 when unknown
            if (( speed > 0 )); then
                M_UTIL_PCT=$(pct_of $(( M_RATE_BPS * 8 )) $(( speed * 1000000 )))
            fi
            if valid_int "$last_segs" && valid_int "$last_retrans" && (( outsegs > last_segs )); then
                M_RETRANS_PCT=$(pct_of $(( retrans - last_retrans )) $(( outsegs - last_segs )))
            fi
            if valid_int "$last_over" && (( overflows >= last_over )); then
                M_OVERFLOWS=$(( overflows - last_over ))
            fi
            if valid_int "$last_drop" && (( drops >= last_drop )); then
                M_DROPS=$(( drops - last_drop ))
            fi
        fi
    fi

    S[iface]="$IFACE"
    S[last_ts]="$now"
    S[last_rx]="$rx"
    S[last_tx]="$tx"
    S[last_segs]="$outsegs"
    S[last_retrans]="$retrans"
    S[last_over]="$overflows"
    S[last_drop]="$drops"
}

classify_load() {
    STATUS_BUSY=0 STATUS_IDLE=0
    (( M_ELAPSED > 0 )) || return 0
    if (( M_UTIL_PCT >= 0 )); then
        (( M_UTIL_PCT >= BUSY_UTIL_PCT )) && STATUS_BUSY=1
        (( M_UTIL_PCT < IDLE_UTIL_PCT )) && STATUS_IDLE=1
    else
        (( M_RATE_BPS >= BUSY_RATE_FALLBACK )) && STATUS_BUSY=1
        (( M_RATE_BPS < IDLE_RATE_FALLBACK )) && STATUS_IDLE=1
    fi
    # CPU load can only mark a sample busy when the link is not idle: on a
    # shared VPS the load often comes from other processes, and letting it win
    # over an idle link would raise values forever and never shrink them.
    if (( ! STATUS_IDLE && M_LOAD1 >= M_CORES * 100 )); then
        STATUS_BUSY=1
    fi
    return 0
}

mem_pressure() { (( M_AVAIL_PCT < MEM_PRESSURE_AVAIL_PCT )); }

# --- planning ----------------------------------------------------------------

PLAN=()   # entries of "key|value|reason"

plan_set() { # key value reason
    PLAN+=("$1|$2|$3")
}

raise_tuple() { # key field(1-based) step_pct max
    local key="$1" field="$2" step="$3" max="$4" cur val
    local -a parts
    cur=$(sysctl_get "$key")
    read -r -a parts <<<"$cur"
    [[ ${#parts[@]} -ge $field ]] || return 0
    val=${parts[$((field - 1))]}
    valid_int "$val" || return 0
    val=$(( val + val * step / 100 ))
    (( val > max )) && val=$max
    (( val > parts[$((field - 1))] )) || return 0
    parts[$((field - 1))]=$val
    plan_set "$key" "${parts[*]}" "cap raised under load"
}

plan_adjustments() {
    PLAN=()

    local key cur base step target

    # 1) backlog follows the link, both directions, with hysteresis
    key=net.core.netdev_max_backlog
    cur=$(sysctl_get "$key"); base=${BASE[$key]:-$cur}
    if valid_int "$cur"; then
        if (( STATUS_BUSY )); then
            step=$(( cur * RAISE_STEP_PCT / 100 ))
            target=$(clamp $(( cur + step )) "$base" "$MAX_BACKLOG")
            (( target > cur )) && plan_set "$key" "$target" "busy link"
        elif (( STATUS_IDLE )); then
            local streak=$(( ${S[idle_streak]:-0} + 1 ))
            if (( streak >= IDLE_STREAK_TO_LOWER && cur > base )); then
                step=$(( cur * LOWER_STEP_PCT / 100 ))
                (( step < 1 )) && step=1
                target=$(clamp $(( cur - step )) "$base" "$MAX_BACKLOG")
                (( target < cur )) && plan_set "$key" "$target" "idle link (30+ min)"
            fi
        fi
    fi

    # 2) accept-side caps only grow, on real pressure signals
    if (( M_OVERFLOWS > 0 || M_DROPS > 0 || M_RETRANS_PCT > RETRANS_PRESSURE_PCT )) && ! mem_pressure; then
        key=net.core.somaxconn
        cur=$(sysctl_get "$key")
        if valid_int "$cur" && (( cur < MAX_SOMAXCONN )); then
            step=$(( cur * RAISE_STEP_PCT / 100 )); (( step < 128 )) && step=128
            target=$(clamp $(( cur + step )) "$cur" "$MAX_SOMAXCONN")
            plan_set "$key" "$target" "listen overflow/retrans pressure"
        fi
        key=net.ipv4.tcp_max_syn_backlog
        cur=$(sysctl_get "$key")
        if valid_int "$cur" && (( cur < MAX_SYN_BACKLOG )); then
            step=$(( cur * RAISE_STEP_PCT / 100 )); (( step < 256 )) && step=256
            target=$(clamp $(( cur + step )) "$cur" "$MAX_SYN_BACKLOG")
            plan_set "$key" "$target" "listen overflow/retrans pressure"
        fi
    fi

    # 3) buffer caps grow with sustained traffic, bounded by RAM/4 and 64 MiB
    if (( STATUS_BUSY )) && ! mem_pressure; then
        local ram_mb cap
        ram_mb=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
        cap=$(( ram_mb * 1024 * 1024 / 4 ))
        (( cap > MAX_BUFFER_CAP )) && cap=$MAX_BUFFER_CAP

        raise_tuple net.core.rmem_max 1 "$RAISE_STEP_PCT" "$cap"
        raise_tuple net.core.wmem_max 1 "$RAISE_STEP_PCT" "$cap"
        raise_tuple net.ipv4.tcp_rmem 3 "$RAISE_STEP_PCT" "$cap"
        raise_tuple net.ipv4.tcp_wmem 3 "$RAISE_STEP_PCT" "$cap"
    fi

    # 4) tcp_mem: only under real socket-memory pressure and with RAM to spare
    if (( M_TCP_MEM_PCT >= 80 )) && ! mem_pressure; then
        key=net.ipv4.tcp_mem
        cur=$(sysctl_get "$key")
        local -a tm
        read -r -a tm <<<"$cur"
        if [[ ${#tm[@]} -eq 3 ]]; then
            local ram_pages cap_hi mid hi
            ram_pages=$(awk '/^MemTotal:/ {print int($2/4)}' /proc/meminfo)
            cap_hi=$(( ram_pages / 2 ))
            mid=$(( tm[1] + tm[1] / 10 ))
            hi=$(( tm[2] + tm[2] / 10 ))
            (( hi > cap_hi )) && hi=$cap_hi
            (( mid > hi )) && mid=$hi
            if (( hi > tm[2] )); then
                plan_set "$key" "${tm[0]} $mid $hi" "TCP memory pressure"
            fi
        fi
    fi

    # 5) txqueue: only when the NIC actually reports tx drops
    local tx_drops cur_q
    tx_drops=$(read_u64 "/sys/class/net/$IFACE/statistics/tx_dropped")
    if valid_int "${S[last_txdrops]:-}" && (( tx_drops > ${S[last_txdrops]} )); then
        cur_q=$(read_u64 "/sys/class/net/$IFACE/tx_queue_len")
        if (( cur_q > 0 && cur_q < MAX_TXQUEUELEN )); then
            target=$(clamp $(( cur_q * 2 )) "$cur_q" "$MAX_TXQUEUELEN")
            plan_set "iface.txqueuelen" "$target" "NIC tx drops"
        fi
    fi
    S[last_txdrops]="$tx_drops"

    # 6) conntrack table: grow only with headroom
    if (( M_CT_PCT >= CONNTRACK_PRESSURE_PCT )) && ! mem_pressure \
        && [[ -w /proc/sys/net/netfilter/nf_conntrack_max ]]; then
        cur=$(read_u64 /proc/sys/net/netfilter/nf_conntrack_max)
        if (( cur > 0 )); then
            plan_set "net.netfilter.nf_conntrack_max" "$(( cur + cur / 4 ))" "conntrack near full"
        fi
    fi
}

apply_plan() {
    local entry key value reason
    for entry in ${PLAN[@]+"${PLAN[@]}"}; do
        IFS='|' read -r key value reason <<<"$entry"
        if [[ $key == "iface.txqueuelen" ]]; then
            if (( DRY_RUN )); then
                log INFO "[dry-run] would set $IFACE txqueuelen -> $value ($reason)"
            elif ip link set dev "$IFACE" txqueuelen "$value" 2>/dev/null; then
                log CHANGE "$IFACE txqueuelen -> $value ($reason)"
            else
                log WARN "could not set txqueuelen on $IFACE"
            fi
            continue
        fi
        sysctl_set "$key" "$value" || true
    done
}

update_streak() {
    if (( STATUS_IDLE && M_ELAPSED > 0 )); then
        S[idle_streak]=$(( ${S[idle_streak]:-0} + 1 ))
    else
        S[idle_streak]=0
    fi
}

# --- modes -------------------------------------------------------------------

cmd_once() {
    need_root
    ensure_dirs
    acquire_lock
    load_state
    load_baseline
    detect_iface
    [[ -n $IFACE ]] || die "no network interface found."

    if ! (( FORCE )) && valid_int "${S[last_ts]:-}"; then
        local since=$(( $(date +%s) - S[last_ts] ))
        if (( since < MIN_SAMPLE_INTERVAL )); then
            log INFO "last sample was ${since}s ago (< ${MIN_SAMPLE_INTERVAL}s); skipping (use --force to override)."
            return 0
        fi
    fi

    capture_baseline
    gather_metrics
    classify_load
    plan_adjustments
    apply_plan
    update_streak
    persist_sysctls
    save_state

    log INFO "sample: iface=$IFACE rx=$(human_rate "$M_RX_BPS") tx=$(human_rate "$M_TX_BPS") util=${M_UTIL_PCT}% load=${M_LOAD1}/100 cores=$M_CORES avail=${M_AVAIL_PCT}% retrans=${M_RETRANS_PCT}% overflows=$M_OVERFLOWS"
    if (( ${#PLAN[@]} == 0 )); then
        log INFO "no change needed."
    fi
}

capture_baseline() {
    load_baseline
    [[ ${#BASE[@]} -gt 0 ]] && return 0
    local key
    for key in "${MANAGED_KEYS[@]}"; do
        BASE["$key"]=$(sysctl_get "$key")
    done
    save_baseline
}

cmd_install() {
    need_root
    ensure_dirs
    capture_baseline
    install -m 755 "${BASH_SOURCE[0]}" "$INSTALL_PATH"
    log OK "installed to $INSTALL_PATH"

    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        cat > "/etc/systemd/system/${TIMER_NAME}.service" <<EOF
[Unit]
Description=AS-Adaptive traffic optimizer (one sample)
After=network-online.target

[Service]
Type=oneshot
ExecStart=$INSTALL_PATH --once
EOF
        cat > "/etc/systemd/system/${TIMER_NAME}.timer" <<EOF
[Unit]
Description=Run AS-Adaptive every 5 minutes

[Timer]
# OnCalendar always re-arms; OnUnitActiveSec alone went to "infinity"
# after the first run on some hosts (systemd 255)
OnCalendar=*:0/5
AccuracySec=30s
RandomizedDelaySec=20

[Install]
WantedBy=timers.target
EOF
        systemctl daemon-reload
        systemctl enable --now "${TIMER_NAME}.timer" >/dev/null
        rm -f "$CRON_FILE"
        log OK "systemd timer enabled: ${TIMER_NAME}.timer (every 5 minutes, no reboot needed)"
    else
        mkdir -p "$(dirname "$CRON_FILE")"
        cat > "$CRON_FILE" <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
*/5 * * * * root flock -n $LOCK_FILE $INSTALL_PATH --once >> $LOG_FILE 2>&1
EOF
        chmod 644 "$CRON_FILE"
        log OK "cron job installed: $CRON_FILE (every 5 minutes)"
    fi
    log INFO "run '$INSTALL_PATH --status' to watch it."
}

cmd_uninstall() {
    need_root
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now "${TIMER_NAME}.timer" >/dev/null 2>&1 || true
    fi
    rm -f "/etc/systemd/system/${TIMER_NAME}.service" "/etc/systemd/system/${TIMER_NAME}.timer" "$CRON_FILE"
    command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload || true
    rm -f "$INSTALL_PATH"
    log OK "timer, cron job and $INSTALL_PATH removed."
    log INFO "current sysctl values were kept. Use --restore first if you want the baseline back."
}

cmd_restore() {
    need_root
    ensure_dirs
    load_baseline
    if [[ ${#BASE[@]} -eq 0 ]]; then
        log WARN "no baseline saved ($BASELINE_FILE); nothing to restore."
        return 0
    fi
    local key
    for key in "${MANAGED_KEYS[@]}"; do
        [[ -n ${BASE[$key]:-} ]] || continue
        sysctl_set "$key" "${BASE[$key]}" || true
    done
    persist_sysctls
    rm -f "$SYSCTL_CONF"
    log OK "baseline values restored and $SYSCTL_CONF removed."
}

cmd_status() {
    ensure_dirs
    load_state
    load_baseline
    printf '%sAS-Adaptive %s%s\n' "$C_BOLD" "$VERSION" "$C_RESET"
    printf '%-34s %-24s %s\n' "KEY" "CURRENT" "BASELINE"
    local key
    for key in "${MANAGED_KEYS[@]}"; do
        printf '%-34s %-24s %s\n' "$key" "$(sysctl_get "$key")" "${BASE[$key]:-?}"
    done
    echo
    if [[ -n ${S[last_ts]:-} ]]; then
        printf 'last sample: %s  iface: %s  idle streak: %s\n' \
            "$(date -d "@${S[last_ts]}" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "${S[last_ts]}")" \
            "${S[iface]:-?}" "${S[idle_streak]:-0}"
    else
        echo "no sample recorded yet."
    fi
    if command -v systemctl >/dev/null 2>&1; then
        printf 'timer: %s\n' "$(systemctl is-active "${TIMER_NAME}.timer" 2>/dev/null || echo inactive)"
    elif [[ -f $CRON_FILE ]]; then
        printf 'cron:  %s\n' "$CRON_FILE"
    fi
    echo
    echo "recent decisions:"
    grep -E '\[(CHANGE|WARN)\]' "$LOG_FILE" 2>/dev/null | tail -n 8 || echo "  (none)"
}

usage() {
    cat <<EOF
AS-Adaptive v$VERSION - traffic-aware live tuner (no reboot)

Usage: $(basename "$0") MODE [options]

Modes:
  --once        sample traffic/resources once and adjust (used by the timer)
  --install     install to $INSTALL_PATH and enable the 5-minute timer
  --uninstall   remove the timer and the installed script
  --status      current values, baseline, last sample, recent decisions
  --restore     put the baseline values back
  -h, --help    this help

Options:
  --force       run --once even if the last sample is recent
  --dry-run     show the decisions without changing anything
EOF
}

main() {
    local mode=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --once) mode="once"; shift ;;
            --install) mode="install"; shift ;;
            --uninstall) mode="uninstall"; shift ;;
            --restore) mode="restore"; shift ;;
            --status) mode="status"; shift ;;
            --force) FORCE=1; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            -h|--help) usage; return 0 ;;
            -V|--version) echo "AS-Adaptive $VERSION"; return 0 ;;
            *) log ERROR "unknown option: $1"; usage; return 2 ;;
        esac
    done
    case "$mode" in
        once) cmd_once ;;
        install) cmd_install ;;
        uninstall) cmd_uninstall ;;
        restore) cmd_restore ;;
        status) cmd_status ;;
        "") usage ;;
    esac
}

if [[ "${AS_ADAPTIVE_LIB:-0}" != "1" ]]; then
    main "$@"
fi
