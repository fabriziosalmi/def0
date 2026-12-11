#!/bin/sh
# DEF0CANARY7Q
curl -fsSLo tool.tgz https://x.example/tool.tgz
sha256sum -c tool.tgz.sha256
tar xzf tool.tgz
