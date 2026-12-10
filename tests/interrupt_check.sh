#!/bin/bash
# Interrupt test: start a real scan, send SIGINT mid-flight, verify partial report + no leaked processes.
cd /home/bhas/work/csowas-manage-infra/tools/secrets/k8s-secret-impact || exit 1
SIG=${1:-INT}
rm -rf /tmp/r_i /tmp/i.out /tmp/i.err
python3 main.py --namespaces int-wf-shared,appconnect,wm-ai-shared --api-mode proxy -o /tmp/r_i >/tmp/i.out 2>/tmp/i.err &
PID=$!
sleep 14
echo "proxies-before: $(pgrep -fc 'kubectl proxy')"
kill -$SIG $PID
wait $PID
echo "exit=$?"
sleep 1
echo "proxies-after: $(pgrep -fc 'kubectl proxy')"
echo "leftover-socket-dirs: $(ls /tmp | grep -c '^ksi-')"
grep -E 'interrupt' /tmp/i.err | cut -c1-200
grep -E 'Status|transport=' /tmp/i.out | cut -c1-200
python3 - <<'PY'
import json
r = json.load(open('/tmp/r_i/secret-dependency-report.json'))
print('interrupted', r['interrupted'], r['interrupt_signal'], [c['status'] for c in r['clusters']])
print('gaps', [e['error'][:70] for c in r['clusters'] for e in c['errors']][:2])
PY
