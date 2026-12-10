#!/bin/bash
# Leak check: no kubectl proxy processes and no ksi-* socket dirs left behind.
echo "proxy processes: $(pgrep -x kubectl -a | grep -c ' proxy')"
echo "socket dirs: $(ls /tmp | grep -c '^ksi-')"
rm -rf /tmp/r_k /tmp/r_p /tmp/r_i /tmp/r_full /tmp/*.out /tmp/*.err /tmp/full.done /tmp/smoke.py /tmp/crd.py
