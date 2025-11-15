"""
Input Validation and Sanitization Module
Provides functions for validating and sanitizing user input.

Note: Validation is a defense-in-depth measure.
PRIMARY DEFENSE should always be parameterized queries/ORM.
"""

from .validators import (
    validate_username,
    validate_email,
    validate_numeric_input,
    validate_sql_safe,
    sanitize_string,
    sanitize_html,
    is_alphanumeric,
    is_safe_search_term,
    validate_input_length,
    detect_sql_injection_patterns
)

from .sanitizers import (
    InputSanitizer,
    SQLInputValidator,
    WhitelistValidator
)

__all__ = [
    'validate_username',
    'validate_email',
    'validate_numeric_input',
    'validate_sql_safe',
    'sanitize_string',
    'sanitize_html',
    'is_alphanumeric',
    'is_safe_search_term',
    'validate_input_length',
    'detect_sql_injection_patterns',
    'InputSanitizer',
    'SQLInputValidator',
    'WhitelistValidator',
]
