#!/bin/bash
cd /home/bhas/work/csowas-manage-infra/tools/secrets/k8s-secret-impact || exit 1
ls -la reports 2>&1
for b in node chromium chromium-browser google-chrome firefox; do printf "%s: " $b; command -v $b || echo none; done
node --version 2>&1 | head -1
python3 -c "import playwright" 2>&1 | tail -1
