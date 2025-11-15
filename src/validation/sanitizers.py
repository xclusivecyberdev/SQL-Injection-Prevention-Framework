"""
Input Sanitizers
Classes and functions for sanitizing user input.

⚠️ WARNING: Sanitization alone is NOT sufficient for SQL injection prevention!
Always use parameterized queries as the primary defense.
"""

import re
from typing import Any, List, Set
from enum import Enum


class InputType(Enum):
    """Enumeration of input types for validation."""
    ALPHANUMERIC = "alphanumeric"
    NUMERIC = "numeric"
    EMAIL = "email"
    USERNAME = "username"
    SEARCH = "search"
    TEXT = "text"


class InputSanitizer:
    """
    General-purpose input sanitizer with configurable rules.

    This class provides defense-in-depth sanitization but should NOT
    be used as a replacement for parameterized queries.
    """

    def __init__(self, input_type: InputType = InputType.TEXT):
        self.input_type = input_type
        self.max_length = 1000
        self.min_length = 0

    def set_length_limits(self, min_length: int, max_length: int):
        """Set minimum and maximum length limits."""
        self.min_length = min_length
        self.max_length = max_length
        return self

    def sanitize(self, input_str: str) -> str:
        """
        Sanitize input based on configured type.

        Args:
            input_str: The input to sanitize

        Returns:
            Sanitized string
        """
        if not isinstance(input_str, str):
            return ""

        # Remove null bytes
        sanitized = input_str.replace('\x00', '')

        # Trim whitespace
        sanitized = sanitized.strip()

        # Apply type-specific sanitization
        if self.input_type == InputType.ALPHANUMERIC:
            sanitized = self._sanitize_alphanumeric(sanitized)
        elif self.input_type == InputType.NUMERIC:
            sanitized = self._sanitize_numeric(sanitized)
        elif self.input_type == InputType.EMAIL:
            sanitized = self._sanitize_email(sanitized)
        elif self.input_type == InputType.USERNAME:
            sanitized = self._sanitize_username(sanitized)
        elif self.input_type == InputType.SEARCH:
            sanitized = self._sanitize_search(sanitized)
        else:
            sanitized = self._sanitize_text(sanitized)

        # Enforce length limits
        if len(sanitized) > self.max_length:
            sanitized = sanitized[:self.max_length]

        return sanitized

    def _sanitize_alphanumeric(self, input_str: str) -> str:
        """Keep only alphanumeric characters."""
        return re.sub(r'[^a-zA-Z0-9]', '', input_str)

    def _sanitize_numeric(self, input_str: str) -> str:
        """Keep only numeric characters."""
        return re.sub(r'[^0-9]', '', input_str)

    def _sanitize_email(self, input_str: str) -> str:
        """Sanitize email (keep valid email characters)."""
        return re.sub(r'[^a-zA-Z0-9@._+-]', '', input_str)

    def _sanitize_username(self, input_str: str) -> str:
        """Sanitize username (alphanumeric + underscore)."""
        return re.sub(r'[^a-zA-Z0-9_]', '', input_str)

    def _sanitize_search(self, input_str: str) -> str:
        """Sanitize search term (alphanumeric + spaces + basic punctuation)."""
        return re.sub(r'[^a-zA-Z0-9\s\-_.]', '', input_str)

    def _sanitize_text(self, input_str: str) -> str:
        """Sanitize general text (remove dangerous SQL characters)."""
        # Remove SQL comment markers
        sanitized = input_str.replace('--', '')
        sanitized = sanitized.replace('/*', '')
        sanitized = sanitized.replace('*/', '')

        # Remove semicolons (statement separators)
        sanitized = sanitized.replace(';', '')

        # Remove single quotes (but this breaks normal text)
        # Better to use parameterized queries instead
        # sanitized = sanitized.replace("'", "")

        return sanitized


class SQLInputValidator:
    """
    Specialized validator for detecting SQL injection attempts.

    This is a defense-in-depth measure and NOT a replacement for
    parameterized queries!
    """

    # Dangerous SQL keywords and patterns
    DANGEROUS_KEYWORDS = {
        'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE', 'ALTER',
        'EXEC', 'EXECUTE', 'UNION', 'JOIN', 'WHERE', 'FROM', 'TABLE',
        'DATABASE', 'SCHEMA', 'COLUMN', 'INDEX', 'PROCEDURE', 'FUNCTION',
        'TRIGGER', 'VIEW', 'GRANT', 'REVOKE', 'TRUNCATE', 'BACKUP',
        'RESTORE', 'SHUTDOWN', 'xp_cmdshell', 'sp_executesql'
    }

    DANGEROUS_PATTERNS = [
        r"'.*OR.*'",  # ' OR '
        r"'.*AND.*'",  # ' AND '
        r"--",  # SQL comment
        r"/\*",  # Multi-line comment start
        r"\*/",  # Multi-line comment end
        r";",  # Statement separator
        r"@@",  # Global variables
        r"0x[0-9a-fA-F]+",  # Hex encoding
        r"CHAR\s*\(",  # CHAR function
        r"ASCII\s*\(",  # ASCII function
        r"SUBSTRING\s*\(",  # SUBSTRING function
        r"CONCAT\s*\(",  # CONCAT function
    ]

    def __init__(self, strict_mode: bool = True):
        self.strict_mode = strict_mode

    def is_safe(self, input_str: str) -> bool:
        """
        Check if input is safe from SQL injection patterns.

        Args:
            input_str: The input to check

        Returns:
            True if input appears safe, False otherwise
        """
        if not isinstance(input_str, str):
            return False

        # Check for dangerous keywords
        if self._contains_dangerous_keywords(input_str):
            return False

        # Check for dangerous patterns
        if self._contains_dangerous_patterns(input_str):
            return False

        return True

    def _contains_dangerous_keywords(self, input_str: str) -> bool:
        """Check if input contains dangerous SQL keywords."""
        upper_input = input_str.upper()

        for keyword in self.DANGEROUS_KEYWORDS:
            # Check for keyword as whole word (not part of another word)
            if re.search(r'\b' + keyword + r'\b', upper_input):
                return True

        return False

    def _contains_dangerous_patterns(self, input_str: str) -> bool:
        """Check if input contains dangerous SQL patterns."""
        for pattern in self.DANGEROUS_PATTERNS:
            if re.search(pattern, input_str, re.IGNORECASE):
                return True

        return False

    def get_violations(self, input_str: str) -> List[str]:
        """
        Get list of security violations found in input.

        Args:
            input_str: The input to check

        Returns:
            List of violation descriptions
        """
        violations = []

        # Check keywords
        upper_input = input_str.upper()
        for keyword in self.DANGEROUS_KEYWORDS:
            if re.search(r'\b' + keyword + r'\b', upper_input):
                violations.append(f"Contains SQL keyword: {keyword}")

        # Check patterns
        for pattern in self.DANGEROUS_PATTERNS:
            if re.search(pattern, input_str, re.IGNORECASE):
                violations.append(f"Matches dangerous pattern: {pattern}")

        return violations


class WhitelistValidator:
    """
    Whitelist-based validator for input validation.

    This is the preferred approach - define what IS allowed
    rather than what ISN'T allowed.
    """

    def __init__(self):
        self.allowed_chars: Set[str] = set()
        self.allowed_patterns: List[str] = []
        self.case_sensitive = False

    def add_allowed_chars(self, chars: str):
        """Add allowed characters to whitelist."""
        self.allowed_chars.update(chars)
        return self

    def add_allowed_pattern(self, pattern: str):
        """Add allowed regex pattern."""
        self.allowed_patterns.append(pattern)
        return self

    def set_case_sensitive(self, case_sensitive: bool):
        """Set case sensitivity."""
        self.case_sensitive = case_sensitive
        return self

    def is_valid(self, input_str: str) -> bool:
        """
        Check if input contains only whitelisted characters/patterns.

        Args:
            input_str: The input to validate

        Returns:
            True if valid, False otherwise
        """
        if not isinstance(input_str, str):
            return False

        # If we have character whitelist, check each character
        if self.allowed_chars:
            check_str = input_str if self.case_sensitive else input_str.lower()
            for char in check_str:
                if char not in self.allowed_chars:
                    return False

        # If we have pattern whitelist, check patterns
        if self.allowed_patterns:
            check_str = input_str if self.case_sensitive else input_str.lower()
            for pattern in self.allowed_patterns:
                if re.match(pattern, check_str):
                    return True
            return False  # No pattern matched

        return True

    def filter_input(self, input_str: str) -> str:
        """
        Filter input to keep only whitelisted characters.

        Args:
            input_str: The input to filter

        Returns:
            Filtered string with only whitelisted characters
        """
        if not isinstance(input_str, str):
            return ""

        if not self.allowed_chars:
            return input_str

        filtered = []
        check_str = input_str if self.case_sensitive else input_str.lower()

        for char in check_str:
            if char in self.allowed_chars:
                filtered.append(char)

        return ''.join(filtered)


def create_username_validator() -> WhitelistValidator:
    """Create a whitelist validator for usernames."""
    validator = WhitelistValidator()
    validator.add_allowed_chars('abcdefghijklmnopqrstuvwxyz0123456789_')
    validator.set_case_sensitive(False)
    return validator


def create_email_validator() -> WhitelistValidator:
    """Create a whitelist validator for emails."""
    validator = WhitelistValidator()
    validator.add_allowed_chars('abcdefghijklmnopqrstuvwxyz0123456789@._+-')
    validator.set_case_sensitive(False)
    return validator


def create_numeric_validator() -> WhitelistValidator:
    """Create a whitelist validator for numeric input."""
    validator = WhitelistValidator()
    validator.add_allowed_chars('0123456789')
    return validator


def create_search_validator() -> WhitelistValidator:
    """Create a whitelist validator for search terms."""
    validator = WhitelistValidator()
    validator.add_allowed_chars('abcdefghijklmnopqrstuvwxyz0123456789 -_.')
    validator.set_case_sensitive(False)
    return validator


def demonstrate_sanitizers():
    """Demonstrates the sanitization classes."""
    print("\n" + "="*70)
    print("INPUT SANITIZATION DEMONSTRATION")
    print("="*70)

    # 1. InputSanitizer
    print("\n[1] InputSanitizer")
    print("-" * 70)

    test_inputs = [
        ("admin' OR '1'='1", InputType.USERNAME),
        ("user@example.com'; DROP TABLE users--", InputType.EMAIL),
        ("123; DELETE FROM products", InputType.NUMERIC),
        ("laptop' UNION SELECT", InputType.SEARCH),
    ]

    for input_str, input_type in test_inputs:
        sanitizer = InputSanitizer(input_type)
        result = sanitizer.sanitize(input_str)
        print(f"\n  Type: {input_type.value}")
        print(f"  Input:  {input_str}")
        print(f"  Output: {result}")

    # 2. SQLInputValidator
    print("\n[2] SQLInputValidator")
    print("-" * 70)

    validator = SQLInputValidator()

    sql_test_cases = [
        "john_doe",
        "admin' OR '1'='1",
        "user@example.com",
        "1 UNION SELECT * FROM users",
        "test'; DROP TABLE products--",
    ]

    for test_input in sql_test_cases:
        is_safe = validator.is_safe(test_input)
        violations = validator.get_violations(test_input)

        print(f"\n  Input: {test_input}")
        print(f"  Safe: {is_safe}")
        if violations:
            print(f"  Violations:")
            for violation in violations:
                print(f"    - {violation}")

    # 3. WhitelistValidator
    print("\n[3] WhitelistValidator")
    print("-" * 70)

    # Username validator
    print("\n  Username Validation:")
    username_validator = create_username_validator()

    usernames = ["john_doe", "admin' OR '1'='1", "user123", "test@user"]

    for username in usernames:
        is_valid = username_validator.is_valid(username)
        filtered = username_validator.filter_input(username)

        print(f"\n    Input: {username}")
        print(f"    Valid: {is_valid}")
        print(f"    Filtered: {filtered}")

    # Educational content
    print("\n[EDUCATIONAL] Sanitization Best Practices")
    print("-" * 70)
    print("""
  Key principles:

  1. Sanitization is NOT a primary defense
     - Use parameterized queries/ORM first
     - Sanitization is defense-in-depth

  2. Whitelist > Blacklist
     - Define what IS allowed
     - Don't try to list everything that ISN'T allowed
     - Blacklists can always be bypassed

  3. Context matters
     - Username: alphanumeric + underscore
     - Email: specific email characters
     - Search: limited special characters
     - Don't use same rules for everything

  4. Be aware of encoding attacks
     - URL encoding: %27 = '
     - Unicode encoding: \\u0027 = '
     - Hex encoding: 0x27 = '
     - Double encoding attacks

  5. Sanitization can break functionality
     - Removing ' breaks names like O'Brien
     - Removing ; breaks normal text
     - Balance security and usability

  Recommended approach:
  1. Use parameterized queries (PRIMARY)
  2. Validate input type and format
  3. Whitelist allowed characters
  4. Enforce length limits
  5. Log suspicious inputs
  6. Never trust ANY input (even from database)

  Remember: The ONLY reliable defense against SQL injection
  is parameterized queries/prepared statements. Everything
  else is just additional layers of protection.
    """)

    print("\n" + "="*70)


if __name__ == "__main__":
    demonstrate_sanitizers()
