"""
Automated SQL Injection Testing Module
Provides tools for testing applications for SQL injection vulnerabilities.

Use only on systems you own or have explicit permission to test!
"""

from .scanner import SQLInjectionScanner
from .payload_generator import PayloadGenerator
from .fuzzer import SQLInjectionFuzzer

__all__ = [
    'SQLInjectionScanner',
    'PayloadGenerator',
    'SQLInjectionFuzzer',
]
