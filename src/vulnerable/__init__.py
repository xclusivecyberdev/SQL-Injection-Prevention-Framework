"""
Vulnerable Code Examples Module
Contains intentionally vulnerable code for educational purposes.

WARNING: These examples contain SQL injection vulnerabilities.
DO NOT use in production code!
"""

from .classic_sqli import VulnerableUserAuth, VulnerableProductSearch
from .blind_sqli import BlindSQLInjection
from .time_based_sqli import TimeBasedSQLInjection
from .union_based_sqli import UnionBasedSQLInjection
from .error_based_sqli import ErrorBasedSQLInjection
from .second_order_sqli import SecondOrderSQLInjection

__all__ = [
    'VulnerableUserAuth',
    'VulnerableProductSearch',
    'BlindSQLInjection',
    'TimeBasedSQLInjection',
    'UnionBasedSQLInjection',
    'ErrorBasedSQLInjection',
    'SecondOrderSQLInjection',
]
