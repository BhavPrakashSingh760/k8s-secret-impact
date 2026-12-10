#!/bin/bash
# Wait up to $1 seconds (default 240) for the background full scan to finish.
for i in $(seq 1 $(( ${1:-240} / 10 ))); do
  [ -f /tmp/full.done ] && break
  sleep 10
done
cat /tmp/full.done 2>/dev/null || echo still-running
tail -n 2 /tmp/full.err | cut -c1-220
