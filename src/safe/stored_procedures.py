"""
Stored Procedures Examples
Demonstrates secure database operations using stored procedures.

✅ SECURE: Stored procedures provide an additional layer of security.

Note: SQLite has limited support for stored procedures. This module demonstrates
the concept and provides examples that would work with MySQL/PostgreSQL.
"""

import sqlite3
from pathlib import Path
from typing import Dict, Any, List


class SecureStoredProcedures:
    """
    Demonstrates the concept of stored procedures for security.

    Note: Full implementation requires MySQL or PostgreSQL.
    This class shows the security benefits and provides example SQL.
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "data" / "sample.db"
        self.db_path = str(db_path)

    @staticmethod
    def get_mysql_examples() -> Dict[str, str]:
        """
        Returns MySQL stored procedure examples.
        """
        return {
            'create_user': """
                CREATE PROCEDURE create_user(
                    IN p_username VARCHAR(50),
                    IN p_password VARCHAR(255),
                    IN p_email VARCHAR(100),
                    IN p_role VARCHAR(20)
                )
                BEGIN
                    -- Input validation
                    IF LENGTH(p_username) < 3 THEN
                        SIGNAL SQLSTATE '45000'
                        SET MESSAGE_TEXT = 'Username must be at least 3 characters';
                    END IF;

                    -- Insert user
                    INSERT INTO users (username, password, email, role, is_active, created_at)
                    VALUES (p_username, p_password, p_email, p_role, 1, NOW());

                    -- Return the created user ID
                    SELECT LAST_INSERT_ID() AS user_id;
                END
            """,

            'authenticate_user': """
                CREATE PROCEDURE authenticate_user(
                    IN p_username VARCHAR(50),
                    IN p_password VARCHAR(255)
                )
                BEGIN
                    SELECT id, username, email, role
                    FROM users
                    WHERE username = p_username
                      AND password = p_password
                      AND is_active = 1;
                END
            """,

            'search_products': """
                CREATE PROCEDURE search_products(
                    IN p_search_term VARCHAR(100),
                    IN p_category VARCHAR(50),
                    IN p_min_price DECIMAL(10,2),
                    IN p_max_price DECIMAL(10,2)
                )
                BEGIN
                    SELECT id, name, description, price, category, stock
                    FROM products
                    WHERE (name LIKE CONCAT('%', p_search_term, '%')
                       OR description LIKE CONCAT('%', p_search_term, '%'))
                      AND (p_category IS NULL OR category = p_category)
                      AND price BETWEEN p_min_price AND p_max_price
                      AND stock > 0
                    ORDER BY price ASC;
                END
            """,

            'create_order': """
                CREATE PROCEDURE create_order(
                    IN p_user_id INT,
                    IN p_product_id INT,
                    IN p_quantity INT
                )
                BEGIN
                    DECLARE v_price DECIMAL(10,2);
                    DECLARE v_stock INT;
                    DECLARE v_total DECIMAL(10,2);

                    -- Start transaction
                    START TRANSACTION;

                    -- Get product info and lock row
                    SELECT price, stock INTO v_price, v_stock
                    FROM products
                    WHERE id = p_product_id
                    FOR UPDATE;

                    -- Validate stock
                    IF v_stock < p_quantity THEN
                        ROLLBACK;
                        SIGNAL SQLSTATE '45000'
                        SET MESSAGE_TEXT = 'Insufficient stock';
                    END IF;

                    -- Calculate total
                    SET v_total = v_price * p_quantity;

                    -- Create order
                    INSERT INTO orders (user_id, product_id, quantity, total_price, status, order_date)
                    VALUES (p_user_id, p_product_id, p_quantity, v_total, 'pending', NOW());

                    -- Update stock
                    UPDATE products
                    SET stock = stock - p_quantity
                    WHERE id = p_product_id;

                    -- Commit transaction
                    COMMIT;

                    -- Return order ID
                    SELECT LAST_INSERT_ID() AS order_id;
                END
            """,

            'get_user_orders': """
                CREATE PROCEDURE get_user_orders(
                    IN p_user_id INT,
                    IN p_status VARCHAR(20)
                )
                BEGIN
                    SELECT
                        o.id,
                        o.user_id,
                        o.product_id,
                        p.name AS product_name,
                        o.quantity,
                        o.total_price,
                        o.status,
                        o.order_date
                    FROM orders o
                    JOIN products p ON o.product_id = p.id
                    WHERE o.user_id = p_user_id
                      AND (p_status IS NULL OR o.status = p_status)
                    ORDER BY o.order_date DESC;
                END
            """
        }

    @staticmethod
    def get_postgresql_examples() -> Dict[str, str]:
        """
        Returns PostgreSQL stored function examples.
        """
        return {
            'authenticate_user': """
                CREATE OR REPLACE FUNCTION authenticate_user(
                    p_username VARCHAR(50),
                    p_password VARCHAR(255)
                )
                RETURNS TABLE (
                    id INTEGER,
                    username VARCHAR(50),
                    email VARCHAR(100),
                    role VARCHAR(20)
                ) AS $$
                BEGIN
                    RETURN QUERY
                    SELECT u.id, u.username, u.email, u.role
                    FROM users u
                    WHERE u.username = p_username
                      AND u.password = p_password
                      AND u.is_active = TRUE;
                END;
                $$ LANGUAGE plpgsql;
            """,

            'search_products': """
                CREATE OR REPLACE FUNCTION search_products(
                    p_search_term VARCHAR(100),
                    p_min_price NUMERIC DEFAULT 0,
                    p_max_price NUMERIC DEFAULT 999999
                )
                RETURNS TABLE (
                    id INTEGER,
                    name VARCHAR(100),
                    description TEXT,
                    price NUMERIC,
                    category VARCHAR(50),
                    stock INTEGER
                ) AS $$
                BEGIN
                    RETURN QUERY
                    SELECT p.id, p.name, p.description, p.price, p.category, p.stock
                    FROM products p
                    WHERE (p.name ILIKE '%' || p_search_term || '%'
                       OR p.description ILIKE '%' || p_search_term || '%')
                      AND p.price BETWEEN p_min_price AND p_max_price
                    ORDER BY p.price ASC;
                END;
                $$ LANGUAGE plpgsql;
            """,

            'create_order_transaction': """
                CREATE OR REPLACE FUNCTION create_order_transaction(
                    p_user_id INTEGER,
                    p_product_id INTEGER,
                    p_quantity INTEGER
                )
                RETURNS INTEGER AS $$
                DECLARE
                    v_price NUMERIC;
                    v_stock INTEGER;
                    v_total NUMERIC;
                    v_order_id INTEGER;
                BEGIN
                    -- Get product info
                    SELECT price, stock INTO v_price, v_stock
                    FROM products
                    WHERE id = p_product_id
                    FOR UPDATE;

                    -- Validate stock
                    IF v_stock < p_quantity THEN
                        RAISE EXCEPTION 'Insufficient stock';
                    END IF;

                    -- Calculate total
                    v_total := v_price * p_quantity;

                    -- Create order
                    INSERT INTO orders (user_id, product_id, quantity, total_price, status)
                    VALUES (p_user_id, p_product_id, p_quantity, v_total, 'pending')
                    RETURNING id INTO v_order_id;

                    -- Update stock
                    UPDATE products
                    SET stock = stock - p_quantity
                    WHERE id = p_product_id;

                    RETURN v_order_id;
                END;
                $$ LANGUAGE plpgsql;
            """
        }

    def demonstrate_stored_procedure_usage(self):
        """
        Demonstrates how to call stored procedures securely.
        """
        print("\n[DEMONSTRATION] Calling Stored Procedures")
        print("-" * 70)

        examples = {
            'MySQL': """
                # Python code to call MySQL stored procedure
                import mysql.connector

                conn = mysql.connector.connect(
                    host='localhost',
                    user='user',
                    password='password',
                    database='mydb'
                )
                cursor = conn.cursor()

                # SECURE: Call stored procedure with parameters
                cursor.callproc('authenticate_user', ['admin', 'password123'])

                # Get results
                for result in cursor.stored_results():
                    rows = result.fetchall()
                    print(rows)

                cursor.close()
                conn.close()
            """,

            'PostgreSQL': """
                # Python code to call PostgreSQL function
                import psycopg2

                conn = psycopg2.connect(
                    host='localhost',
                    database='mydb',
                    user='user',
                    password='password'
                )
                cursor = conn.cursor()

                # SECURE: Call function with parameters
                cursor.execute(
                    "SELECT * FROM authenticate_user(%s, %s)",
                    ('admin', 'password123')
                )

                rows = cursor.fetchall()
                print(rows)

                cursor.close()
                conn.close()
            """,

            'SQLAlchemy': """
                # Using SQLAlchemy to call stored procedures
                from sqlalchemy import create_engine, text

                engine = create_engine('mysql://user:password@localhost/mydb')

                with engine.connect() as conn:
                    # SECURE: Call procedure with bound parameters
                    result = conn.execute(
                        text("CALL authenticate_user(:username, :password)"),
                        {"username": "admin", "password": "password123"}
                    )

                    for row in result:
                        print(row)
            """
        }

        for db_type, code in examples.items():
            print(f"\n  {db_type} Example:")
            print(code)


def demonstrate_stored_procedures():
    """Main demonstration of stored procedures."""
    print("\n" + "="*70)
    print("STORED PROCEDURES FOR SQL INJECTION PREVENTION")
    print("="*70)

    sp = SecureStoredProcedures()

    # Show MySQL examples
    print("\n[1] MySQL Stored Procedure Examples")
    print("-" * 70)
    mysql_examples = sp.get_mysql_examples()

    for name, sql in mysql_examples.items():
        print(f"\n  Procedure: {name}")
        print("  " + "-" * 66)
        print(sql)

    # Show PostgreSQL examples
    print("\n[2] PostgreSQL Function Examples")
    print("-" * 70)
    pg_examples = sp.get_postgresql_examples()

    for name, sql in pg_examples.items():
        print(f"\n  Function: {name}")
        print("  " + "-" * 66)
        print(sql)

    # Show usage
    sp.demonstrate_stored_procedure_usage()

    # Educational content
    print("\n[EDUCATIONAL] Stored Procedures for Security")
    print("-" * 70)
    print("""
  Benefits of Stored Procedures:

  1. SQL Injection Prevention:
     - Parameters are automatically handled safely
     - No dynamic SQL construction in application code
     - Database validates and escapes all inputs

  2. Performance:
     - Compiled and cached by database
     - Reduced network traffic
     - Optimized execution plans

  3. Security:
     - Centralized security logic
     - Access control at procedure level
     - Hide database schema from application
     - Audit trail of procedure calls

  4. Maintainability:
     - Business logic in one place
     - Easier to update and test
     - Database-side validation

  5. Consistency:
     - Enforce business rules
     - Transactions handled properly
     - Data integrity maintained

  Best Practices:

  1. Always use parameters, never concatenate SQL
  2. Implement input validation within procedures
  3. Use appropriate data types
  4. Handle errors properly
  5. Limit privileges to EXECUTE only
  6. Log procedure execution for auditing
  7. Use transactions for multi-step operations
  8. Document procedure behavior

  Security Considerations:

  ✓ DO:
    - Use stored procedures for sensitive operations
    - Validate inputs within the procedure
    - Grant minimal privileges
    - Use parameterized calls from application

  ✗ DON'T:
    - Build dynamic SQL inside procedures with CONCAT/||
    - Trust application-layer validation only
    - Grant broad database privileges
    - Expose error details to users

  Limitations:

  - Not all databases support stored procedures (e.g., SQLite)
  - Can be harder to version control
  - May lock you into specific database
  - Debugging can be challenging
  - Requires DBA involvement for changes

  Conclusion:

  Stored procedures are ONE tool for preventing SQL injection, but not
  a silver bullet. They work best in combination with:
  - Parameterized queries in application code
  - Input validation
  - Output encoding
  - Principle of least privilege
  - Regular security audits
    """)

    print("\n" + "="*70)


if __name__ == "__main__":
    demonstrate_stored_procedures()
