"""
SQL Injection Prevention Framework
A comprehensive educational framework for understanding and preventing SQL injection attacks.
"""

__version__ = "1.0.0"
__author__ = "SQL Security Education Project"

from . import vulnerable
from . import safe
from . import validation
from . import testing
from . import challenges

__all__ = ['vulnerable', 'safe', 'validation', 'testing', 'challenges']
