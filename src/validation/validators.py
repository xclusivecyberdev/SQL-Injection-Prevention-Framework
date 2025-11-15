"""
Input Validators
Functions for validating user input to detect potential SQL injection attempts.

⚠️ IMPORTANT: These validators are DEFENSE IN DEPTH only!
Always use parameterized queries as the primary defense.
"""

import re
from typing import Tuple, List
import validators as validator_lib


# SQL Injection Pattern Detection
SQL_INJECTION_PATTERNS = [
    r"(\bOR\b|\bAND\b).*=.*",  # OR 1=1, AND 1=1
    r"'.*--",  # SQL comments
    r"';.*--",  # Statement termination with comment
    r"\bUNION\b.*\bSELECT\b",  # UNION-based injection
    r"\bSELECT\b.*\bFROM\b",  # SELECT statements
    r"\bINSERT\b.*\bINTO\b",  # INSERT statements
    r"\bUPDATE\b.*\bSET\b",  # UPDATE statements
    r"\bDELETE\b.*\bFROM\b",  # DELETE statements
    r"\bDROP\b.*\bTABLE\b",  # DROP TABLE
    r"\bEXEC\b|\bEXECUTE\b",  # EXEC/EXECUTE
    r";\s*(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE)",  # Multiple statements
    r"/\*.*\*/",  # Multi-line comments
    r"xp_cmdshell",  # SQL Server command execution
    r"benchmark\s*\(",  # MySQL benchmark function
    r"sleep\s*\(",  # MySQL/PostgreSQL sleep function
    r"pg_sleep\s*\(",  # PostgreSQL sleep
    r"waitfor\s+delay",  # SQL Server delay
    r"CAST\s*\(",  # Type casting for errors
    r"CONVERT\s*\(",  # Type conversion
    r"CHAR\s*\(",  # Character conversion
    r"CONCAT\s*\(",  # String concatenation
    r"SUBSTR\s*\(",  # Substring function
    r"@@version",  # Database version
    r"information_schema",  # MySQL/PostgreSQL metadata
    r"sysobjects",  # SQL Server metadata
    r"syscolumns",  # SQL Server metadata
]


def detect_sql_injection_patterns(input_str: str, case_sensitive: bool = False) -> Tuple[bool, List[str]]:
    """
    Detects potential SQL injection patterns in input.

    Args:
        input_str: The input string to check
        case_sensitive: Whether to perform case-sensitive matching

    Returns:
        Tuple of (is_suspicious, list_of_matched_patterns)
    """
    if not isinstance(input_str, str):
        return False, []

    matched_patterns = []
    flags = 0 if case_sensitive else re.IGNORECASE

    for pattern in SQL_INJECTION_PATTERNS:
        if re.search(pattern, input_str, flags):
            matched_patterns.append(pattern)

    return len(matched_patterns) > 0, matched_patterns


def validate_username(username: str, min_length: int = 3, max_length: int = 50) -> Tuple[bool, str]:
    """
    Validates username for safety.

    Args:
        username: The username to validate
        min_length: Minimum length
        max_length: Maximum length

    Returns:
        Tuple of (is_valid, error_message)
    """
    if not isinstance(username, str):
        return False, "Username must be a string"

    if len(username) < min_length:
        return False, f"Username must be at least {min_length} characters"

    if len(username) > max_length:
        return False, f"Username must not exceed {max_length} characters"

    # Allow only alphanumeric and underscore
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return False, "Username can only contain letters, numbers, and underscores"

    # Check for SQL injection patterns
    is_suspicious, patterns = detect_sql_injection_patterns(username)
    if is_suspicious:
        return False, f"Username contains suspicious patterns: {patterns[0]}"

    return True, ""


def validate_email(email: str) -> Tuple[bool, str]:
    """
    Validates email address.

    Args:
        email: The email to validate

    Returns:
        Tuple of (is_valid, error_message)
    """
    if not isinstance(email, str):
        return False, "Email must be a string"

    # Use validators library for proper email validation
    if not validator_lib.email(email):
        return False, "Invalid email format"

    # Check for SQL injection patterns
    is_suspicious, patterns = detect_sql_injection_patterns(email)
    if is_suspicious:
        return False, f"Email contains suspicious patterns: {patterns[0]}"

    if len(email) > 100:
        return False, "Email is too long"

    return True, ""


def validate_numeric_input(value: str, min_val: int = None, max_val: int = None) -> Tuple[bool, str]:
    """
    Validates numeric input.

    Args:
        value: The value to validate
        min_val: Minimum allowed value
        max_val: Maximum allowed value

    Returns:
        Tuple of (is_valid, error_message)
    """
    if not isinstance(value, (str, int)):
        return False, "Value must be a string or integer"

    # Try to convert to integer
    try:
        num_value = int(value)
    except ValueError:
        return False, "Value must be a valid integer"

    # Check range
    if min_val is not None and num_value < min_val:
        return False, f"Value must be at least {min_val}"

    if max_val is not None and num_value > max_val:
        return False, f"Value must not exceed {max_val}"

    # Check for SQL injection patterns in string representation
    if isinstance(value, str):
        is_suspicious, patterns = detect_sql_injection_patterns(value)
        if is_suspicious:
            return False, f"Value contains suspicious patterns: {patterns[0]}"

    return True, ""


def validate_sql_safe(input_str: str) -> Tuple[bool, str]:
    """
    Checks if input is safe from SQL injection patterns.

    Note: This is NOT a replacement for parameterized queries!

    Args:
        input_str: The input to check

    Returns:
        Tuple of (is_safe, error_message)
    """
    if not isinstance(input_str, str):
        return False, "Input must be a string"

    # Check for SQL injection patterns
    is_suspicious, patterns = detect_sql_injection_patterns(input_str)

    if is_suspicious:
        return False, f"Input contains SQL injection patterns: {', '.join(patterns[:3])}"

    return True, ""


def sanitize_string(input_str: str, max_length: int = None) -> str:
    """
    Sanitizes a string by removing potentially dangerous characters.

    Warning: This is NOT sufficient for SQL injection prevention!
    Always use parameterized queries.

    Args:
        input_str: The string to sanitize
        max_length: Maximum allowed length

    Returns:
        Sanitized string
    """
    if not isinstance(input_str, str):
        return ""

    # Remove null bytes
    sanitized = input_str.replace('\x00', '')

    # Remove SQL comment markers
    sanitized = sanitized.replace('--', '')
    sanitized = sanitized.replace('/*', '')
    sanitized = sanitized.replace('*/', '')

    # Remove semicolons (statement terminators)
    sanitized = sanitized.replace(';', '')

    # Trim whitespace
    sanitized = sanitized.strip()

    # Limit length
    if max_length and len(sanitized) > max_length:
        sanitized = sanitized[:max_length]

    return sanitized


def sanitize_html(input_str: str) -> str:
    """
    Sanitizes HTML to prevent XSS and SQL injection in HTML contexts.

    Args:
        input_str: The string to sanitize

    Returns:
        Sanitized string
    """
    import bleach

    # Allow only basic formatting tags
    allowed_tags = ['b', 'i', 'u', 'em', 'strong', 'p', 'br']
    allowed_attributes = {}

    sanitized = bleach.clean(
        input_str,
        tags=allowed_tags,
        attributes=allowed_attributes,
        strip=True
    )

    return sanitized


def is_alphanumeric(input_str: str, allow_spaces: bool = False, allow_underscore: bool = False) -> bool:
    """
    Checks if input contains only alphanumeric characters.

    Args:
        input_str: The string to check
        allow_spaces: Whether to allow spaces
        allow_underscore: Whether to allow underscores

    Returns:
        True if input is alphanumeric, False otherwise
    """
    if not isinstance(input_str, str):
        return False

    if allow_spaces and allow_underscore:
        pattern = r'^[a-zA-Z0-9_ ]+$'
    elif allow_spaces:
        pattern = r'^[a-zA-Z0-9 ]+$'
    elif allow_underscore:
        pattern = r'^[a-zA-Z0-9_]+$'
    else:
        pattern = r'^[a-zA-Z0-9]+$'

    return bool(re.match(pattern, input_str))


def is_safe_search_term(search_term: str, max_length: int = 100) -> Tuple[bool, str]:
    """
    Validates search term for safety.

    Args:
        search_term: The search term to validate
        max_length: Maximum allowed length

    Returns:
        Tuple of (is_safe, error_message)
    """
    if not isinstance(search_term, str):
        return False, "Search term must be a string"

    if len(search_term) > max_length:
        return False, f"Search term too long (max {max_length} characters)"

    # Allow alphanumeric, spaces, and basic punctuation
    if not re.match(r'^[a-zA-Z0-9\s\-_.]+$', search_term):
        return False, "Search term contains invalid characters"

    # Check for SQL injection patterns
    is_suspicious, patterns = detect_sql_injection_patterns(search_term)
    if is_suspicious:
        return False, f"Search term contains suspicious patterns: {patterns[0]}"

    return True, ""


def validate_input_length(input_str: str, min_length: int = 0, max_length: int = 1000) -> Tuple[bool, str]:
    """
    Validates input length.

    Args:
        input_str: The input to validate
        min_length: Minimum allowed length
        max_length: Maximum allowed length

    Returns:
        Tuple of (is_valid, error_message)
    """
    if not isinstance(input_str, str):
        return False, "Input must be a string"

    length = len(input_str)

    if length < min_length:
        return False, f"Input too short (minimum {min_length} characters)"

    if length > max_length:
        return False, f"Input too long (maximum {max_length} characters)"

    return True, ""


def demonstrate_validators():
    """Demonstrates the validation functions."""
    print("\n" + "="*70)
    print("INPUT VALIDATION DEMONSTRATION")
    print("="*70)

    # Test cases
    test_cases = [
        {
            'name': 'Valid Username',
            'input': 'john_doe',
            'validator': validate_username,
            'expected': True
        },
        {
            'name': 'SQL Injection in Username',
            'input': "admin' OR '1'='1",
            'validator': validate_username,
            'expected': False
        },
        {
            'name': 'Valid Email',
            'input': 'user@example.com',
            'validator': validate_email,
            'expected': True
        },
        {
            'name': 'SQL Injection in Email',
            'input': "admin'--@example.com",
            'validator': validate_email,
            'expected': False
        },
        {
            'name': 'Valid Numeric Input',
            'input': '42',
            'validator': lambda x: validate_numeric_input(x, 0, 100),
            'expected': True
        },
        {
            'name': 'SQL Injection in Numeric',
            'input': "1 OR 1=1",
            'validator': lambda x: validate_numeric_input(x),
            'expected': False
        },
        {
            'name': 'Valid Search Term',
            'input': 'laptop',
            'validator': is_safe_search_term,
            'expected': True
        },
        {
            'name': 'SQL Injection in Search',
            'input': "' UNION SELECT * FROM users --",
            'validator': is_safe_search_term,
            'expected': False
        }
    ]

    for i, test in enumerate(test_cases, 1):
        print(f"\n[Test {i}] {test['name']}")
        print("-" * 70)
        print(f"  Input: {test['input']}")

        result = test['validator'](test['input'])
        is_valid = result[0] if isinstance(result, tuple) else result
        error_msg = result[1] if isinstance(result, tuple) and len(result) > 1 else ""

        print(f"  Valid: {is_valid}")
        if error_msg:
            print(f"  Error: {error_msg}")

        status = "✓ PASS" if is_valid == test['expected'] else "✗ FAIL"
        print(f"  Status: {status}")

    # Educational content
    print("\n[EDUCATIONAL] Input Validation Best Practices")
    print("-" * 70)
    print("""
  Important points about input validation:

  1. Validation is DEFENSE IN DEPTH, not primary defense
     - Primary defense: Parameterized queries/ORM
     - Validation: Additional security layer

  2. Whitelist approach is better than blacklist
     - Define what IS allowed, not what ISN'T
     - Blacklists can be bypassed with encoding, etc.

  3. Validate on both client AND server side
     - Client-side: User experience
     - Server-side: Security (never trust client)

  4. Validate data type, length, format, and range
     - Don't just check for SQL keywords
     - Ensure data fits expected format

  5. Context-specific validation
     - Username: alphanumeric + underscore
     - Email: proper email format
     - Numeric: actually a number in valid range
     - Search: limited character set

  6. Never rely solely on validation
     - Attackers can bypass validation
     - Encoding can hide malicious input
     - Always use parameterized queries

  Common mistakes to avoid:
  ✗ Blacklist-only approach (easy to bypass)
  ✗ Client-side validation only
  ✗ Not validating data from your own database
  ✗ Using validation as replacement for parameterization
  ✗ Overly permissive validation rules
    """)

    print("\n" + "="*70)


if __name__ == "__main__":
    demonstrate_validators()
