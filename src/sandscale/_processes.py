# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The shell scripts behind background processes (``Sandboxes.start_process`` and friends).

They run through the exec route, so they work on every image that has ``sh`` (BusyBox included).
The remote MCP's ``sandbox_process`` runs the same text (a test keeps the copies identical)."""

PROCESS_START_SCRIPT = r'''set -u; d=/tmp/.ws-procs/$1; mkdir -p "$d" || exit 1
if [ -n "$2" ]; then cd "$2" || { echo "cannot enter $2" >&2; exit 1; }; fi
printf '%s' "$3" > "$d/cmd"; rm -f "$d/exit" "$d/pid"
S=; command -v setsid >/dev/null 2>&1 && S=setsid
( $S sh -c 'echo $$ > "$1"; command -v bash >/dev/null 2>&1 && exec bash -lc "$2"; exec sh -c "$2"' sh "$d/pid" "$3" > "$d/log" 2>&1 < /dev/null; echo $? > "$d/exit" ) > /dev/null 2>&1 &
i=0; while [ ! -s "$d/pid" ] && [ "$i" -lt 30 ]; do i=$((i+1)); sleep 1; done
cat "$d/pid"'''

PROCESS_LIST_SCRIPT = r'''echo "now $(date +%s)"
for d in /tmp/.ws-procs/*/; do [ -d "$d" ] || continue; d=${d%/}; id=${d##*/}
pid=$(cat "$d/pid" 2>/dev/null); code=; end=
if [ -f "$d/exit" ]; then st=exited; code=$(cat "$d/exit"); end=$(stat -c %Y "$d/exit" 2>/dev/null)
elif [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then st=running
else st=lost; fi
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$st" "$code" "$pid" "$(head -c 120 "$d/cmd" 2>/dev/null | tr '\n\t' '  ')" \
  "$(stat -c %Y "$d/cmd" 2>/dev/null)" "$end" "$(wc -c < "$d/log" 2>/dev/null | tr -d ' ')" "$(tail -n 1 "$d/log" 2>/dev/null | head -c 160 | tr '\t\r\n' '   ')"
done'''

PROCESS_LOGS_SCRIPT = r'''d=/tmp/.ws-procs/$1; f=$d/log; [ -f "$f" ] || { echo "no process $1" >&2; exit 2; }
wc -c < "$f"
pid=$(cat "$d/pid" 2>/dev/null)
if [ -f "$d/exit" ]; then echo "exited $(cat "$d/exit")"; elif [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then echo running; else echo lost; fi
if [ "$2" -ge 0 ]; then tail -c +"$(($2 + 1))" "$f" | head -c "$3"; else tail -c "$3" "$f"; fi'''

PROCESS_KILL_SCRIPT = r'''d=/tmp/.ws-procs/$1; [ -d "$d" ] || { echo "no process $1" >&2; exit 2; }
pid=$(cat "$d/pid" 2>/dev/null); [ -n "$pid" ] || { echo "not started" >&2; exit 2; }
kill -s "$2" -- "-$pid" 2>/dev/null || kill -s "$2" "$pid" 2>/dev/null || { echo "not running"; exit 0; }
echo signalled'''

PROCESS_WAIT_PORT_SCRIPT = r'''hex=$(printf '%04X' "$1"); i=0
while [ "$i" -lt "$2" ]; do
  if grep -qi ":$hex [0-9A-F:]* 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null; then echo ready; exit 0; fi
  i=$((i+1)); sleep 1
done
echo timeout; exit 1'''
