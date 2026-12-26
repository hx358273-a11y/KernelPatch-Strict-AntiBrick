#!/system/bin/sh
#
# kpm_antibrick_log.sh
#
# Collect [KPM_ANTI_BRICK] kernel log lines from dmesg, convert the kernel
# epoch timestamp to local time, and append them to:
#
#   /data/adb/kpm_antibrick/antibrick.log
#
# The collector is designed to run from:
#
#   /data/adb/service.d/kpm_antibrick_log.sh
#
# It rotates the log at 5 MiB and keeps three old files.  dmesg is a ring
# buffer: lines emitted before the collector starts, or lost during a panic,
# cannot be recovered.  A sequence gap is written into the log when detected.

LOG_DIR=/data/adb/kpm_antibrick
LOG_FILE="$LOG_DIR/antibrick.log"
STATE_FILE="$LOG_DIR/.collector_state"
DMESG_TMP="$LOG_DIR/.dmesg.kpm"
NEW_TMP="$LOG_DIR/.new.kpm"
MAX_BYTES=5242880
KEEP_FILES=3
POLL_SECONDS=5
TAG='[KPM_ANTI_BRICK]'

mkdir -p "$LOG_DIR" 2>/dev/null
: >> "$LOG_FILE" 2>/dev/null

# State file:
#   line 1: boot_id
#   line 2: last sequence number
#   line 3: module load nonce
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
[ -n "$BOOT_ID" ] || BOOT_ID=unknown

LAST_SEQ=0
LAST_NONCE=""
SKIP_OLD=0
OLD_BOOT=""
if [ -f "$STATE_FILE" ]; then
    OLD_BOOT=$(sed -n '1p' "$STATE_FILE" 2>/dev/null)
    OLD_SEQ=$(sed -n '2p' "$STATE_FILE" 2>/dev/null)
    LAST_NONCE=$(sed -n '3p' "$STATE_FILE" 2>/dev/null)
    case "$OLD_SEQ" in
        ''|*[!0-9]*) LAST_SEQ=0 ;;
        *) LAST_SEQ=$OLD_SEQ ;;
    esac
fi

if [ "$BOOT_ID" = "unknown" ] || [ "$OLD_BOOT" != "$BOOT_ID" ]; then
    LAST_SEQ=0
fi

rotate_logs() {
    [ -f "$LOG_FILE" ] || return 0
    size=$(wc -c < "$LOG_FILE" 2>/dev/null)
    case "$size" in ''|*[!0-9]*) size=0 ;; esac
    [ "$size" -gt "$MAX_BYTES" ] || return 0

    i=$KEEP_FILES
    while [ "$i" -gt 1 ]; do
        prev=$((i - 1))
        [ -f "$LOG_FILE.$prev" ] && mv -f "$LOG_FILE.$prev" "$LOG_FILE.$i"
        i=$prev
    done
    mv -f "$LOG_FILE" "$LOG_FILE.1"
    : > "$LOG_FILE"
}

write_state() {
    printf '%s\n%s\n%s\n' "$BOOT_ID" "$LAST_SEQ" "$LAST_NONCE" > "$STATE_FILE" 2>/dev/null
}

while true; do
    rotate_logs

    dmesg 2>/dev/null | grep -F "$TAG" > "$DMESG_TMP" 2>/dev/null

    # A fresh module load starts a new sequence.  Detect it by its nonce so
    # module unload/load cycles do not hide new records.  Only the message that
    # starts immediately after the first [KPM_ANTI_BRICK] tag is considered.
    nonce_now=""
    while IFS= read -r line; do
        rest=${line#*"$TAG"}
        case "$rest" in
            " loaded:"*)
                n=$(printf '%s\n' "$rest" | sed -n 's/.*load_nonce=\([0-9a-fA-F]*\).*/\1/p')
                [ -n "$n" ] && nonce_now="$n"
                ;;
        esac
    done < "$DMESG_TMP"
    if [ -n "$nonce_now" ]; then
        if [ "$nonce_now" != "$LAST_NONCE" ]; then
            LAST_SEQ=0
            LAST_NONCE="$nonce_now"
        fi
        # Re-establish the boundary on every poll.  dmesg is a ring buffer, so
        # old events from a previous module load can still be present after the
        # new "loaded:" line has been seen and no new event followed yet.
        SKIP_OLD=1
    else
        SKIP_OLD=0
    fi

    : > "$NEW_TMP"
    while IFS= read -r line; do
        rest=${line#*"$TAG"}

        if [ "$SKIP_OLD" = "1" ]; then
            case "$rest" in
                " loaded:"*)
                    case "$rest" in
                        *"load_nonce=$LAST_NONCE"*) SKIP_OLD=0 ;;
                    esac
                    ;;
            esac
            continue
        fi

        case "$rest" in
            " seq="*) ;;
            *) continue ;;
        esac

        seq=$(printf '%s\n' "$rest" | sed -n 's/^ seq=\([0-9][0-9]*\) .*/\1/p')
        [ -n "$seq" ] || continue
        case "$seq" in *[!0-9]*) continue ;; esac
        [ "$seq" -le "$LAST_SEQ" ] && continue

        if [ "$LAST_SEQ" -gt 0 ] && [ "$seq" -gt $((LAST_SEQ + 1)) ]; then
            printf '%s [MISSING] sequence gap: last=%s next=%s\n' \
                "$(date '+%Y-%m-%d %H:%M:%S %z' 2>/dev/null)" "$LAST_SEQ" "$seq" >> "$NEW_TMP"
        fi

        ts=$(printf '%s\n' "$rest" | sed -n 's/^ seq=[0-9][0-9]* time=\([0-9][0-9]*\).*/\1/p')
        stamp=""
        if [ -n "$ts" ] && [ "$ts" -gt 0 ] 2>/dev/null; then
            stamp=$(date -d "@$ts" '+%Y-%m-%d %H:%M:%S %z' 2>/dev/null)
        fi
        [ -n "$stamp" ] || stamp=$(date '+%Y-%m-%d %H:%M:%S %z' 2>/dev/null)

        printf '%s %s\n' "$stamp" "$line" >> "$NEW_TMP"
        LAST_SEQ=$seq
    done < "$DMESG_TMP"

    [ -s "$NEW_TMP" ] && cat "$NEW_TMP" >> "$LOG_FILE"
    : > "$NEW_TMP"
    write_state
    sleep "$POLL_SECONDS"
done
