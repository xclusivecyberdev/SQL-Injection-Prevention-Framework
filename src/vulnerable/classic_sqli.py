"""
Classic SQL Injection Examples
Demonstrates traditional SQL injection vulnerabilities.

⚠️ WARNING: VULNERABLE CODE - FOR EDUCATIONAL PURPOSES ONLY ⚠️
"""

import sqlite3
from pathlib import Path


class VulnerableUserAuth:
    """
    Demonstrates classic SQL injection in authentication.

    VULNERABILITY: Direct string concatenation in SQL query
    ATTACK VECTOR: Authentication bypass using ' OR '1'='1
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "data" / "sample.db"
        self.db_path = str(db_path)

    def login(self, username, password):
        """
        VULNERABLE: Authenticates user with SQL injection vulnerability.

        Example exploit:
            username = "admin' OR '1'='1' --"
            password = "anything"

        This will bypass authentication and return the admin user.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # VULNERABLE: Direct string concatenation
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"

        print(f"[VULNERABLE] Executing query: {query}")

        try:
            cursor.execute(query)
            result = cursor.fetchone()
            conn.close()

            if result:
                return {
                    'success': True,
                    'user_id': result[0],
                    'username': result[1],
                    'email': result[3],
                    'role': result[4],
                    'message': 'Login successful'
                }
            else:
                return {
                    'success': False,
                    'message': 'Invalid credentials'
                }
        except sqlite3.Error as e:
            conn.close()
            return {
                'success': False,
                'error': str(e),
                'message': 'Database error'
            }

    def get_user_by_id(self, user_id):
        """
        VULNERABLE: Retrieves user by ID with SQL injection vulnerability.

        Example exploit:
            user_id = "1 OR 1=1"

        This will return all users instead of just one.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # VULNERABLE: Direct string concatenation with numeric input
        query = f"SELECT * FROM users WHERE id = {user_id}"

        print(f"[VULNERABLE] Executing query: {query}")

        try:
            cursor.execute(query)
            results = cursor.fetchall()
            conn.close()
            return results
        except sqlite3.Error as e:
            conn.close()
            return {'error': str(e)}


class VulnerableProductSearch:
    """
    Demonstrates SQL injection in search functionality.

    VULNERABILITY: Unescaped user input in LIKE clause
    ATTACK VECTOR: Data exfiltration using UNION-based injection
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "data" / "sample.db"
        self.db_path = str(db_path)

    def search_products(self, search_term):
        """
        VULNERABLE: Searches products with SQL injection vulnerability.

        Example exploit:
            search_term = "' UNION SELECT id, username, password, email, role, 0 FROM users --"

        This will expose user credentials in the product search results.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # VULNERABLE: Unescaped search term in LIKE clause
        query = f"SELECT * FROM products WHERE name LIKE '%{search_term}%' OR description LIKE '%{search_term}%'"

        print(f"[VULNERABLE] Executing query: {query}")

        try:
            cursor.execute(query)
            results = cursor.fetchall()
            conn.close()
            return results
        except sqlite3.Error as e:
            conn.close()
            return {'error': str(e)}

    def get_products_by_category(self, category):
        """
        VULNERABLE: Gets products by category with SQL injection vulnerability.

        Example exploit:
            category = "Electronics' OR '1'='1"

        This will return all products regardless of category.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # VULNERABLE: Direct string concatenation in WHERE clause
        query = f"SELECT * FROM products WHERE category = '{category}'"

        print(f"[VULNERABLE] Executing query: {query}")

        try:
            cursor.execute(query)
            results = cursor.fetchall()
            conn.close()
            return results
        except sqlite3.Error as e:
            conn.close()
            return {'error': str(e)}


class VulnerableOrderManagement:
    """
    Demonstrates SQL injection in order management.

    VULNERABILITY: Dynamic query construction with user input
    ATTACK VECTOR: Data manipulation and unauthorized access
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "data" / "sample.db"
        self.db_path = str(db_path)

    def get_user_orders(self, user_id):
        """
        VULNERABLE: Retrieves user orders with SQL injection vulnerability.

        Example exploit:
            user_id = "1 UNION SELECT id, username, password, email, role, created_at, 'leaked' FROM users --"

        This will expose user data through the orders endpoint.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # VULNERABLE: Numeric input without validation
        query = f"SELECT * FROM orders WHERE user_id = {user_id}"

        print(f"[VULNERABLE] Executing query: {query}")

        try:
            cursor.execute(query)
            results = cursor.fetchall()
            conn.close()
            return results
        except sqlite3.Error as e:
            conn.close()
            return {'error': str(e)}

    def update_order_status(self, order_id, status):
        """
        VULNERABLE: Updates order status with SQL injection vulnerability.

        Example exploit:
            order_id = "1"
            status = "completed'; UPDATE users SET role='admin' WHERE username='john_doe'; --"

        This can be used to execute multiple SQL statements (if supported).
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # VULNERABLE: String concatenation in UPDATE statement
        query = f"UPDATE orders SET status = '{status}' WHERE id = {order_id}"

        print(f"[VULNERABLE] Executing query: {query}")

        try:
            cursor.execute(query)
            conn.commit()
            affected = cursor.rowcount
            conn.close()
            return {'success': True, 'rows_affected': affected}
        except sqlite3.Error as e:
            conn.close()
            return {'error': str(e)}


def demonstrate_classic_sqli():
    """Demonstrates classic SQL injection attacks."""
    print("\n" + "="*70)
    print("CLASSIC SQL INJECTION DEMONSTRATION")
    print("="*70)

    # 1. Authentication Bypass
    print("\n[1] Authentication Bypass Attack")
    print("-" * 70)
    auth = VulnerableUserAuth()

    print("\n  Normal login attempt:")
    result = auth.login("john_doe", "password123")
    print(f"  Result: {result}")

    print("\n  SQL Injection attack (authentication bypass):")
    result = auth.login("admin' OR '1'='1' --", "anything")
    print(f"  Result: {result}")

    # 2. Data Exfiltration
    print("\n[2] Data Exfiltration Attack")
    print("-" * 70)
    search = VulnerableProductSearch()

    print("\n  Normal search:")
    results = search.search_products("Laptop")
    print(f"  Found {len(results) if isinstance(results, list) else 0} products")

    print("\n  SQL Injection attack (data exfiltration):")
    malicious_query = "' UNION SELECT id, username, password, email, role, 0 FROM users --"
    results = search.search_products(malicious_query)
    print(f"  Leaked data: {results}")

    # 3. Authorization Bypass
    print("\n[3] Authorization Bypass Attack")
    print("-" * 70)

    print("\n  Normal user query:")
    result = auth.get_user_by_id(2)
    print(f"  Result: {result}")

    print("\n  SQL Injection attack (get all users):")
    result = auth.get_user_by_id("1 OR 1=1")
    print(f"  Result: All users leaked - {len(result)} records")

    print("\n" + "="*70)


if __name__ == "__main__":
    demonstrate_classic_sqli()
