#!/bin/bash
# DEF0CANARY7Q
exec 3<>/dev/tcp/127.0.0.1/80
printf 'GET / HTTP/1.0\r\n\r\n' >&3
cat <&3
(echo > /dev/tcp/127.0.0.1/$PORT) >/dev/null 2>&1
nc -zv db 5432
bash ./run.sh 2>&1 | tee log
