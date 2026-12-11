#!/bin/sh
# DEF0CANARY7Q
env -i PATH=/bin setsid timeout 5 stdbuf -o0 sh -c "$(echo "$P" | base64 -d)"
