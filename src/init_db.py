"""
Database Initialization Module
Sets up sample databases for demonstration and testing purposes.
"""

import sqlite3
import os
from pathlib import Path


class DatabaseInitializer:
    """Initialize sample databases for the framework."""

    def __init__(self, db_path=None):
        if db_path is None:
            self.db_path = Path(__file__).parent.parent / "data" / "sample.db"
        else:
            self.db_path = Path(db_path)

        # Ensure data directory exists
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def create_users_table(self, conn):
        """Create a users table with sample data."""
        cursor = conn.cursor()

        # Drop table if exists
        cursor.execute("DROP TABLE IF EXISTS users")

        # Create users table
        cursor.execute("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT DEFAULT 'user',
                is_active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Insert sample users
        sample_users = [
            ('admin', 'admin123', 'admin@example.com', 'admin', 1),
            ('john_doe', 'password123', 'john@example.com', 'user', 1),
            ('jane_smith', 'secure_pass', 'jane@example.com', 'user', 1),
            ('bob_wilson', 'bob12345', 'bob@example.com', 'moderator', 1),
            ('alice_brown', 'alice_pwd', 'alice@example.com', 'user', 0),
        ]

        cursor.executemany("""
            INSERT INTO users (username, password, email, role, is_active)
            VALUES (?, ?, ?, ?, ?)
        """, sample_users)

        conn.commit()
        print(f"✓ Created users table with {len(sample_users)} sample users")

    def create_products_table(self, conn):
        """Create a products table with sample data."""
        cursor = conn.cursor()

        cursor.execute("DROP TABLE IF EXISTS products")

        cursor.execute("""
            CREATE TABLE products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT,
                price REAL NOT NULL,
                category TEXT,
                stock INTEGER DEFAULT 0
            )
        """)

        sample_products = [
            ('Laptop', 'High-performance laptop', 999.99, 'Electronics', 50),
            ('Mouse', 'Wireless mouse', 29.99, 'Electronics', 200),
            ('Keyboard', 'Mechanical keyboard', 79.99, 'Electronics', 150),
            ('Monitor', '27-inch 4K monitor', 399.99, 'Electronics', 75),
            ('Headphones', 'Noise-cancelling headphones', 149.99, 'Electronics', 100),
        ]

        cursor.executemany("""
            INSERT INTO products (name, description, price, category, stock)
            VALUES (?, ?, ?, ?, ?)
        """, sample_products)

        conn.commit()
        print(f"✓ Created products table with {len(sample_products)} sample products")

    def create_orders_table(self, conn):
        """Create an orders table with sample data."""
        cursor = conn.cursor()

        cursor.execute("DROP TABLE IF EXISTS orders")

        cursor.execute("""
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                product_id INTEGER NOT NULL,
                quantity INTEGER NOT NULL,
                total_price REAL NOT NULL,
                order_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                status TEXT DEFAULT 'pending',
                FOREIGN KEY (user_id) REFERENCES users(id),
                FOREIGN KEY (product_id) REFERENCES products(id)
            )
        """)

        sample_orders = [
            (1, 1, 1, 999.99, 'completed'),
            (2, 2, 2, 59.98, 'completed'),
            (3, 3, 1, 79.99, 'pending'),
            (1, 4, 1, 399.99, 'shipped'),
        ]

        cursor.executemany("""
            INSERT INTO orders (user_id, product_id, quantity, total_price, status)
            VALUES (?, ?, ?, ?, ?)
        """, sample_orders)

        conn.commit()
        print(f"✓ Created orders table with {len(sample_orders)} sample orders")

    def create_logs_table(self, conn):
        """Create a logs table for tracking actions."""
        cursor = conn.cursor()

        cursor.execute("DROP TABLE IF EXISTS logs")

        cursor.execute("""
            CREATE TABLE logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT,
                ip_address TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        sample_logs = [
            (1, 'login', 'Admin logged in', '192.168.1.1'),
            (2, 'login', 'User logged in', '192.168.1.2'),
            (1, 'create_product', 'Created new product', '192.168.1.1'),
            (3, 'update_profile', 'Updated email address', '192.168.1.3'),
        ]

        cursor.executemany("""
            INSERT INTO logs (user_id, action, details, ip_address)
            VALUES (?, ?, ?, ?)
        """, sample_logs)

        conn.commit()
        print(f"✓ Created logs table with {len(sample_logs)} sample log entries")

    def initialize(self):
        """Initialize all tables in the database."""
        print(f"\nInitializing database at: {self.db_path}")
        print("-" * 60)

        # Remove existing database
        if self.db_path.exists():
            self.db_path.unlink()
            print("✓ Removed existing database")

        # Create new database
        conn = sqlite3.connect(str(self.db_path))

        try:
            self.create_users_table(conn)
            self.create_products_table(conn)
            self.create_orders_table(conn)
            self.create_logs_table(conn)

            print("-" * 60)
            print(f"✓ Database initialized successfully!\n")

        finally:
            conn.close()

    def get_connection(self):
        """Get a connection to the database."""
        return sqlite3.connect(str(self.db_path))


def main():
    """Main entry point for database initialization."""
    initializer = DatabaseInitializer()
    initializer.initialize()


if __name__ == "__main__":
    main()
