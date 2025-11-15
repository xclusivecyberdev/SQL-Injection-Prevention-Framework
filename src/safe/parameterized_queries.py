"""
Parameterized Query Examples (Prepared Statements)
Demonstrates secure SQL queries using parameterization.

✅ SECURE: These examples properly prevent SQL injection.
"""

import sqlite3
from pathlib import Path
from typing import Optional, List, Dict, Any


class SecureUserAuth:
    """
    Demonstrates secure authentication using parameterized queries.

    SECURE: Uses parameter binding (?, ?, ?) instead of string concatenation
    PROTECTION: SQL injection attacks are completely prevented
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "data" / "sample.db"
        self.db_path = str(db_path)

    def login(self, username: str, password: str) -> Dict[str, Any]:
        """
        SECURE: Authenticates user with parameterized query.

        Even with malicious input like "admin' OR '1'='1' --",
        the query treats it as a literal username string, not SQL code.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # SECURE: Using parameterized query with placeholders
        query = "SELECT * FROM users WHERE username = ? AND password = ?"

        print(f"[SECURE] Executing query: {query}")
        print(f"[SECURE] Parameters: username={username}, password={password}")

        try:
            # Parameters are passed separately, NOT concatenated
            cursor.execute(query, (username, password))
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
            # Don't expose detailed error information
            return {
                'success': False,
                'message': 'Authentication error'
            }

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        """
        SECURE: Retrieves user by ID using parameterized query.

        Even with input like "1 OR 1=1", it's treated as literal value.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # SECURE: Parameterized query for numeric input
        query = "SELECT id, username, email, role, is_active FROM users WHERE id = ?"

        print(f"[SECURE] Executing query: {query}")
        print(f"[SECURE] Parameter: user_id={user_id}")

        try:
            cursor.execute(query, (user_id,))
            result = cursor.fetchone()
            conn.close()

            if result:
                return {
                    'id': result[0],
                    'username': result[1],
                    'email': result[2],
                    'role': result[3],
                    'is_active': bool(result[4])
                }
            return None
        except sqlite3.Error:
            conn.close()
            return None

    def get_users_by_role(self, role: str) -> List[Dict[str, Any]]:
        """
        SECURE: Gets users by role using parameterized query.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # SECURE: Parameterized query with WHERE clause
        query = "SELECT id, username, email, role FROM users WHERE role = ? AND is_active = 1"

        print(f"[SECURE] Executing query: {query}")
        print(f"[SECURE] Parameter: role={role}")

        try:
            cursor.execute(query, (role,))
            results = cursor.fetchall()
            conn.close()

            return [
                {
                    'id': row[0],
                    'username': row[1],
                    'email': row[2],
                    'role': row[3]
                }
                for row in results
            ]
        except sqlite3.Error:
            conn.close()
            return []


class SecureProductSearch:
    """
    Demonstrates secure search functionality using parameterized queries.

    SECURE: Handles search terms safely with parameter binding
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "data" / "sample.db"
        self.db_path = str(db_path)

    def search_products(self, search_term: str) -> List[Dict[str, Any]]:
        """
        SECURE: Searches products using parameterized LIKE query.

        The search term is treated as data, not SQL code.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # SECURE: Parameterized LIKE query
        # Add wildcards in the parameter, not the SQL
        search_pattern = f"%{search_term}%"
        query = """
            SELECT id, name, description, price, category, stock
            FROM products
            WHERE name LIKE ? OR description LIKE ?
        """

        print(f"[SECURE] Executing query: {query}")
        print(f"[SECURE] Parameters: search_pattern={search_pattern}")

        try:
            cursor.execute(query, (search_pattern, search_pattern))
            results = cursor.fetchall()
            conn.close()

            return [
                {
                    'id': row[0],
                    'name': row[1],
                    'description': row[2],
                    'price': row[3],
                    'category': row[4],
                    'stock': row[5]
                }
                for row in results
            ]
        except sqlite3.Error:
            conn.close()
            return []

    def get_products_by_category(self, category: str, min_price: float = 0, max_price: float = 999999) -> List[Dict[str, Any]]:
        """
        SECURE: Gets products with multiple parameters.

        All user inputs are parameterized.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # SECURE: Multiple parameters in query
        query = """
            SELECT id, name, description, price, category, stock
            FROM products
            WHERE category = ? AND price BETWEEN ? AND ?
            ORDER BY price ASC
        """

        print(f"[SECURE] Executing query: {query}")
        print(f"[SECURE] Parameters: category={category}, min_price={min_price}, max_price={max_price}")

        try:
            cursor.execute(query, (category, min_price, max_price))
            results = cursor.fetchall()
            conn.close()

            return [
                {
                    'id': row[0],
                    'name': row[1],
                    'description': row[2],
                    'price': row[3],
                    'category': row[4],
                    'stock': row[5]
                }
                for row in results
            ]
        except sqlite3.Error:
            conn.close()
            return []

    def get_products_by_ids(self, product_ids: List[int]) -> List[Dict[str, Any]]:
        """
        SECURE: Gets multiple products using IN clause with parameters.

        Properly handles dynamic list of IDs.
        """
        if not product_ids:
            return []

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # SECURE: Dynamic IN clause with parameterization
        placeholders = ','.join('?' * len(product_ids))
        query = f"""
            SELECT id, name, description, price, category, stock
            FROM products
            WHERE id IN ({placeholders})
        """

        print(f"[SECURE] Executing query: {query}")
        print(f"[SECURE] Parameters: product_ids={product_ids}")

        try:
            cursor.execute(query, product_ids)
            results = cursor.fetchall()
            conn.close()

            return [
                {
                    'id': row[0],
                    'name': row[1],
                    'description': row[2],
                    'price': row[3],
                    'category': row[4],
                    'stock': row[5]
                }
                for row in results
            ]
        except sqlite3.Error:
            conn.close()
            return []


class SecureOrderManagement:
    """
    Demonstrates secure order management with parameterized queries.

    SECURE: All database operations use parameter binding
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "data" / "sample.db"
        self.db_path = str(db_path)

    def create_order(self, user_id: int, product_id: int, quantity: int, total_price: float) -> Dict[str, Any]:
        """
        SECURE: Creates order with parameterized INSERT.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # SECURE: Parameterized INSERT statement
        query = """
            INSERT INTO orders (user_id, product_id, quantity, total_price, status)
            VALUES (?, ?, ?, ?, 'pending')
        """

        print(f"[SECURE] Executing query: {query}")
        print(f"[SECURE] Parameters: user_id={user_id}, product_id={product_id}, quantity={quantity}, total_price={total_price}")

        try:
            cursor.execute(query, (user_id, product_id, quantity, total_price))
            conn.commit()
            order_id = cursor.lastrowid
            conn.close()

            return {
                'success': True,
                'order_id': order_id,
                'message': 'Order created successfully'
            }
        except sqlite3.Error as e:
            conn.close()
            return {
                'success': False,
                'message': 'Failed to create order'
            }

    def get_user_orders(self, user_id: int) -> List[Dict[str, Any]]:
        """
        SECURE: Retrieves user orders with parameterized query.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # SECURE: Parameterized SELECT with JOIN
        query = """
            SELECT o.id, o.user_id, o.product_id, p.name, o.quantity, o.total_price, o.status, o.order_date
            FROM orders o
            JOIN products p ON o.product_id = p.id
            WHERE o.user_id = ?
            ORDER BY o.order_date DESC
        """

        print(f"[SECURE] Executing query: {query}")
        print(f"[SECURE] Parameter: user_id={user_id}")

        try:
            cursor.execute(query, (user_id,))
            results = cursor.fetchall()
            conn.close()

            return [
                {
                    'id': row[0],
                    'user_id': row[1],
                    'product_id': row[2],
                    'product_name': row[3],
                    'quantity': row[4],
                    'total_price': row[5],
                    'status': row[6],
                    'order_date': row[7]
                }
                for row in results
            ]
        except sqlite3.Error:
            conn.close()
            return []

    def update_order_status(self, order_id: int, status: str) -> Dict[str, Any]:
        """
        SECURE: Updates order status with parameterized query.

        Even if status contains malicious SQL, it's treated as data.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # SECURE: Parameterized UPDATE statement
        query = "UPDATE orders SET status = ? WHERE id = ?"

        print(f"[SECURE] Executing query: {query}")
        print(f"[SECURE] Parameters: status={status}, order_id={order_id}")

        try:
            cursor.execute(query, (status, order_id))
            conn.commit()
            affected = cursor.rowcount
            conn.close()

            return {
                'success': True,
                'rows_affected': affected,
                'message': f'Updated {affected} order(s)'
            }
        except sqlite3.Error:
            conn.close()
            return {
                'success': False,
                'message': 'Failed to update order'
            }


def demonstrate_secure_queries():
    """Demonstrates secure parameterized queries in action."""
    print("\n" + "="*70)
    print("SECURE PARAMETERIZED QUERIES DEMONSTRATION")
    print("="*70)

    # 1. Secure Authentication
    print("\n[1] Secure Authentication")
    print("-" * 70)
    auth = SecureUserAuth()

    print("\n  Normal login:")
    result = auth.login("john_doe", "password123")
    print(f"  Result: {result}")

    print("\n  Attempted SQL injection (BLOCKED):")
    result = auth.login("admin' OR '1'='1' --", "anything")
    print(f"  Result: {result}")
    print(f"  ✓ Injection attempt treated as literal string - Attack FAILED")

    # 2. Secure Search
    print("\n[2] Secure Product Search")
    print("-" * 70)
    search = SecureProductSearch()

    print("\n  Normal search:")
    results = search.search_products("Laptop")
    print(f"  Found {len(results)} products")

    print("\n  Attempted SQL injection in search (BLOCKED):")
    malicious_query = "' UNION SELECT id, username, password, email, role, 0 FROM users --"
    results = search.search_products(malicious_query)
    print(f"  Found {len(results)} products")
    print(f"  ✓ Malicious query treated as literal search term - Attack FAILED")

    # 3. Secure Order Management
    print("\n[3] Secure Order Management")
    print("-" * 70)
    orders = SecureOrderManagement()

    print("\n  Attempted SQL injection in update (BLOCKED):")
    malicious_status = "completed'; DROP TABLE users; --"
    result = orders.update_order_status(1, malicious_status)
    print(f"  Result: {result}")
    print(f"  ✓ Malicious status treated as literal string - Attack FAILED")

    # Educational content
    print("\n[EDUCATIONAL] Why Parameterized Queries Work")
    print("-" * 70)
    print("""
  How parameterized queries prevent SQL injection:

  1. SQL structure and data are separated
  2. Parameters are sent to database separately from query
  3. Database treats parameters as DATA ONLY, never as SQL code
  4. Special characters are automatically escaped by the database driver
  5. Works at the protocol level, not string manipulation

  Example:
    UNSAFE:   "SELECT * FROM users WHERE id = " + user_input
    SAFE:     "SELECT * FROM users WHERE id = ?" with parameter user_input

  Even if user_input = "1 OR 1=1", it's treated as literal value "1 OR 1=1"

  Benefits:
  - Complete protection against SQL injection
  - Better performance (query plan caching)
  - Cleaner, more readable code
  - Database driver handles escaping
  - Works with all SQL statements (SELECT, INSERT, UPDATE, DELETE)
    """)

    print("\n" + "="*70)


if __name__ == "__main__":
    demonstrate_secure_queries()
