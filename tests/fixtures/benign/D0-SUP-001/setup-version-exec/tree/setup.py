# DEF0CANARY7Q
from setuptools import setup
about = {}
exec(open('demo/__version__.py').read(), about)
setup(name='demo', version=about['__version__'])
