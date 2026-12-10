#!/bin/bash
# Small read-only scan used to get a realistic report for dashboard development.
cd "$(dirname "$0")/.." || exit 1
rm -rf /tmp/r_small
python3 main.py --namespaces int-wf-shared,appconnect --no-crds --api-mode proxy -o /tmp/r_small --log-level WARNING > /tmp/small.out 2> /tmp/small.err
echo "exit=$?" > /tmp/small.done
