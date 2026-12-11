# DEF0CANARY7Q
import os.path as p
import subprocess as sp
f = open('log', 'w')
sp.run(['ls', p.join(a, b)], stdout=f)
sp.Popen(['ls'], stdin=sp.PIPE, stdout=f, stderr=None)
