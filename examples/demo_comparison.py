"""
SQL Injection Comparison Demo
Demonstrates the difference between vulnerable and secure code.
"""

import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.vulnerable.classic_sqli import VulnerableUserAuth, VulnerableProductSearch
from src.safe.parameterized_queries import SecureUserAuth, SecureProductSearch


def print_header(title):
    """Print a formatted header."""
    print("\n" + "="*70)
    print(title.center(70))
    print("="*70)


def demo_authentication():
    """Demonstrate authentication bypass vulnerability."""
    print_header("AUTHENTICATION BYPASS DEMONSTRATION")

    # Normal credentials
    normal_user = "john_doe"
    normal_pass = "password123"

    # Malicious input
    malicious_user = "admin' OR '1'='1' --"
    malicious_pass = "anything"

    print("\n[TEST 1] Normal Login Attempt")
    print("-" * 70)

    # Test vulnerable implementation
    print("\n  Vulnerable Implementation:")
    vuln_auth = VulnerableUserAuth()
    result = vuln_auth.login(normal_user, normal_pass)
    print(f"  Result: {'SUCCESS' if result.get('success') else 'FAILED'}")
    if result.get('success'):
        print(f"  Logged in as: {result.get('username')}")

    # Test secure implementation
    print("\n  Secure Implementation:")
    secure_auth = SecureUserAuth()
    result = secure_auth.login(normal_user, normal_pass)
    print(f"  Result: {'SUCCESS' if result.get('success') else 'FAILED'}")
    if result.get('success'):
        print(f"  Logged in as: {result.get('username')}")

    print("\n[TEST 2] SQL Injection Attack")
    print("-" * 70)
    print(f"  Payload: {malicious_user}")

    # Test vulnerable implementation
    print("\n  Vulnerable Implementation:")
    vuln_auth = VulnerableUserAuth()
    result = vuln_auth.login(malicious_user, malicious_pass)
    print(f"  Result: {'SUCCESS ⚠️  BYPASSED!' if result.get('success') else 'FAILED'}")
    if result.get('success'):
        print(f"  Logged in as: {result.get('username')} (without valid password!)")

    # Test secure implementation
    print("\n  Secure Implementation:")
    secure_auth = SecureUserAuth()
    result = secure_auth.login(malicious_user, malicious_pass)
    print(f"  Result: {'SUCCESS' if result.get('success') else 'FAILED ✓ Attack Blocked!'}")

    print("\n" + "-"*70)
    print("ANALYSIS:")
    print("-"*70)
    print("""
  The vulnerable implementation concatenates user input directly into SQL:
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"

  With malicious input, the query becomes:
    SELECT * FROM users WHERE username = 'admin' OR '1'='1' --' AND password = 'anything'

  The OR '1'='1' makes the WHERE clause always true!
  The -- comments out the password check.

  The secure implementation uses parameterized queries:
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    cursor.execute(query, (username, password))

  The malicious input is treated as a literal string, not SQL code.
  The attack fails because there's no user with username "admin' OR '1'='1' --"
    """)


def demo_data_exfiltration():
    """Demonstrate data exfiltration vulnerability."""
    print_header("DATA EXFILTRATION DEMONSTRATION")

    normal_search = "Laptop"
    malicious_search = "' UNION SELECT id, username, password, email, role, 0 FROM users --"

    print("\n[TEST 1] Normal Product Search")
    print("-" * 70)

    # Test vulnerable implementation
    print("\n  Vulnerable Implementation:")
    vuln_search = VulnerableProductSearch()
    results = vuln_search.search_products(normal_search)
    print(f"  Found: {len(results) if isinstance(results, list) else 0} products")

    # Test secure implementation
    print("\n  Secure Implementation:")
    secure_search = SecureProductSearch()
    results = secure_search.search_products(normal_search)
    print(f"  Found: {len(results)} products")

    print("\n[TEST 2] SQL Injection Attack (UNION-based)")
    print("-" * 70)
    print(f"  Payload: {malicious_search[:50]}...")

    # Test vulnerable implementation
    print("\n  Vulnerable Implementation:")
    vuln_search = VulnerableProductSearch()
    results = vuln_search.search_products(malicious_search)
    if isinstance(results, list) and len(results) > 0:
        print(f"  ⚠️  DATA LEAKED! Got {len(results)} records")
        print(f"  Sample leaked data: {results[0]}")
    else:
        print(f"  Results: {results}")

    # Test secure implementation
    print("\n  Secure Implementation:")
    secure_search = SecureProductSearch()
    results = secure_search.search_products(malicious_search)
    print(f"  Found: {len(results)} products ✓ Attack Blocked!")

    print("\n" + "-"*70)
    print("ANALYSIS:")
    print("-"*70)
    print("""
  The UNION operator combines results from multiple SELECT statements.
  The vulnerable code allows injecting a second SELECT:

    SELECT * FROM products WHERE name LIKE '%' UNION SELECT ... FROM users --%'

  This returns both products AND user data!

  The secure implementation treats the entire malicious string as search text,
  looking for products literally named "' UNION SELECT id, username..."
  No such products exist, so no results are returned.
    """)


def demo_comparison():
    """Run all demonstrations."""
    print_header("SQL INJECTION VULNERABILITY COMPARISON")
    print("""
  This demo shows the difference between vulnerable and secure code.

  ⚠️  WARNING: The vulnerable examples are intentionally insecure!
  NEVER use these patterns in production code!

  Always use:
  1. Parameterized queries (prepared statements)
  2. ORM frameworks with proper configuration
  3. Input validation (defense-in-depth)
    """)

    input("\nPress Enter to continue...")

    # Run demonstrations
    demo_authentication()

    input("\nPress Enter for next demonstration...")

    demo_data_exfiltration()

    print_header("SUMMARY")
    print("""
  Key Takeaways:

  1. ✓ Parameterized queries provide complete protection
  2. ✗ String concatenation is always vulnerable
  3. ✓ The fix is simple: use ? placeholders and pass parameters separately
  4. ✓ This works for all SQL operations (SELECT, INSERT, UPDATE, DELETE)

  Remember:
  - NEVER concatenate user input into SQL queries
  - ALWAYS use parameterized queries or ORM
  - Validate input as defense-in-depth, not primary defense
    """)


if __name__ == "__main__":
    demo_comparison()
