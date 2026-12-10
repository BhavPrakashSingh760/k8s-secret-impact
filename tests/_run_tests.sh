#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
which node || echo "no node in WSL PATH"
python3 -W error::ResourceWarning -m unittest discover -s tests 2>&1 | tail -30
