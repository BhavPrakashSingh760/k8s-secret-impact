#!/bin/bash
cd /home/bhas/work/csowas-manage-infra/tools/secrets/k8s-secret-impact || exit 1
rm -rf /tmp/r_full
START=$(date +%s)
python3 main.py --api-mode proxy --secrets-source table -o /tmp/r_full --log-level INFO > /tmp/full.out 2> /tmp/full.err
echo "exit=$? seconds=$(( $(date +%s) - START ))" > /tmp/full.done
