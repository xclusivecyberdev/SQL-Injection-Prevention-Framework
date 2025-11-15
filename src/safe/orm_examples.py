"""
ORM (SQLAlchemy) Examples
Demonstrates secure database operations using SQLAlchemy ORM.

✅ SECURE: ORM automatically handles parameterization and prevents SQL injection.
"""

from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, ForeignKey, Boolean, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from sqlalchemy.sql import func
from pathlib import Path
from typing import List, Optional, Dict, Any
from datetime import datetime

Base = declarative_base()


# ORM Model Definitions
class User(Base):
    """User model with secure ORM mapping."""
    __tablename__ = 'users'

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(50), unique=True, nullable=False)
    password = Column(String(255), nullable=False)
    email = Column(String(100), nullable=False)
    role = Column(String(20), default='user')
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    orders = relationship('Order', back_populates='user')
    logs = relationship('Log', back_populates='user')

    def to_dict(self):
        """Convert to dictionary (excluding password)."""
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }


class Product(Base):
    """Product model with secure ORM mapping."""
    __tablename__ = 'products'

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    description = Column(Text)
    price = Column(Float, nullable=False)
    category = Column(String(50))
    stock = Column(Integer, default=0)

    # Relationships
    orders = relationship('Order', back_populates='product')

    def to_dict(self):
        """Convert to dictionary."""
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'price': self.price,
            'category': self.category,
            'stock': self.stock
        }


class Order(Base):
    """Order model with secure ORM mapping."""
    __tablename__ = 'orders'

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    product_id = Column(Integer, ForeignKey('products.id'), nullable=False)
    quantity = Column(Integer, nullable=False)
    total_price = Column(Float, nullable=False)
    order_date = Column(DateTime, default=datetime.utcnow)
    status = Column(String(20), default='pending')

    # Relationships
    user = relationship('User', back_populates='orders')
    product = relationship('Product', back_populates='orders')

    def to_dict(self):
        """Convert to dictionary."""
        return {
            'id': self.id,
            'user_id': self.user_id,
            'product_id': self.product_id,
            'quantity': self.quantity,
            'total_price': self.total_price,
            'order_date': self.order_date.isoformat() if self.order_date else None,
            'status': self.status
        }


class Log(Base):
    """Log model with secure ORM mapping."""
    __tablename__ = 'logs'

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey('users.id'))
    action = Column(String(100), nullable=False)
    details = Column(Text)
    ip_address = Column(String(45))
    timestamp = Column(DateTime, default=datetime.utcnow)

    # Relationships
    user = relationship('User', back_populates='logs')

    def to_dict(self):
        """Convert to dictionary."""
        return {
            'id': self.id,
            'user_id': self.user_id,
            'action': self.action,
            'details': self.details,
            'ip_address': self.ip_address,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None
        }


class SecureORMOperations:
    """
    Demonstrates secure database operations using SQLAlchemy ORM.

    SECURE: ORM handles all SQL generation and parameterization automatically
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "data" / "sample.db"

        # Create engine and session
        self.engine = create_engine(f'sqlite:///{db_path}')
        Session = sessionmaker(bind=self.engine)
        self.session = Session()

    def authenticate_user(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        """
        SECURE: Authenticates user using ORM query.

        ORM automatically parameterizes the query - no SQL injection possible.
        """
        print(f"\n[SECURE ORM] Authenticating user: {username}")

        try:
            # SECURE: ORM query with filter - automatically parameterized
            user = self.session.query(User).filter(
                User.username == username,
                User.password == password,
                User.is_active == True
            ).first()

            if user:
                return {
                    'success': True,
                    'user': user.to_dict(),
                    'message': 'Login successful'
                }
            else:
                return {
                    'success': False,
                    'message': 'Invalid credentials'
                }
        except Exception as e:
            return {
                'success': False,
                'message': 'Authentication error'
            }

    def search_products(self, search_term: str) -> List[Dict[str, Any]]:
        """
        SECURE: Searches products using ORM with LIKE operator.

        ORM handles parameterization of LIKE queries automatically.
        """
        print(f"\n[SECURE ORM] Searching products: {search_term}")

        try:
            # SECURE: ORM LIKE query - automatically parameterized
            products = self.session.query(Product).filter(
                (Product.name.like(f'%{search_term}%')) |
                (Product.description.like(f'%{search_term}%'))
            ).all()

            return [product.to_dict() for product in products]
        except Exception:
            return []

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        """
        SECURE: Gets user by ID using ORM.

        Even malicious input is safely handled by ORM.
        """
        print(f"\n[SECURE ORM] Getting user by ID: {user_id}")

        try:
            # SECURE: ORM query with filter_by
            user = self.session.query(User).filter_by(id=user_id).first()

            if user:
                return user.to_dict()
            return None
        except Exception:
            return None

    def get_products_by_category(self, category: str, min_price: float = 0, max_price: float = 999999) -> List[Dict[str, Any]]:
        """
        SECURE: Gets products with multiple filters using ORM.

        All parameters are automatically handled safely.
        """
        print(f"\n[SECURE ORM] Getting products: category={category}, price range={min_price}-{max_price}")

        try:
            # SECURE: ORM query with multiple filters
            products = self.session.query(Product).filter(
                Product.category == category,
                Product.price >= min_price,
                Product.price <= max_price
            ).order_by(Product.price.asc()).all()

            return [product.to_dict() for product in products]
        except Exception:
            return []

    def create_order(self, user_id: int, product_id: int, quantity: int, total_price: float) -> Dict[str, Any]:
        """
        SECURE: Creates order using ORM.

        ORM handles INSERT statements securely.
        """
        print(f"\n[SECURE ORM] Creating order: user_id={user_id}, product_id={product_id}")

        try:
            # SECURE: ORM object creation and commit
            order = Order(
                user_id=user_id,
                product_id=product_id,
                quantity=quantity,
                total_price=total_price,
                status='pending'
            )

            self.session.add(order)
            self.session.commit()

            return {
                'success': True,
                'order_id': order.id,
                'message': 'Order created successfully'
            }
        except Exception as e:
            self.session.rollback()
            return {
                'success': False,
                'message': 'Failed to create order'
            }

    def update_order_status(self, order_id: int, status: str) -> Dict[str, Any]:
        """
        SECURE: Updates order status using ORM.

        Even if status contains SQL code, ORM treats it as data.
        """
        print(f"\n[SECURE ORM] Updating order {order_id} to status: {status}")

        try:
            # SECURE: ORM update
            order = self.session.query(Order).filter_by(id=order_id).first()

            if order:
                order.status = status
                self.session.commit()

                return {
                    'success': True,
                    'message': 'Order updated successfully'
                }
            else:
                return {
                    'success': False,
                    'message': 'Order not found'
                }
        except Exception as e:
            self.session.rollback()
            return {
                'success': False,
                'message': 'Failed to update order'
            }

    def get_user_orders_with_details(self, user_id: int) -> List[Dict[str, Any]]:
        """
        SECURE: Gets user orders with JOIN using ORM relationships.

        ORM handles complex JOINs securely.
        """
        print(f"\n[SECURE ORM] Getting orders for user: {user_id}")

        try:
            # SECURE: ORM query with JOIN via relationships
            orders = self.session.query(Order).filter(
                Order.user_id == user_id
            ).order_by(Order.order_date.desc()).all()

            result = []
            for order in orders:
                order_dict = order.to_dict()
                order_dict['product_name'] = order.product.name if order.product else None
                order_dict['username'] = order.user.username if order.user else None
                result.append(order_dict)

            return result
        except Exception:
            return []

    def search_users_by_role(self, role: str) -> List[Dict[str, Any]]:
        """
        SECURE: Searches users by role using ORM.
        """
        print(f"\n[SECURE ORM] Searching users with role: {role}")

        try:
            # SECURE: ORM query with filter
            users = self.session.query(User).filter(
                User.role == role,
                User.is_active == True
            ).all()

            return [user.to_dict() for user in users]
        except Exception:
            return []

    def get_aggregated_stats(self) -> Dict[str, Any]:
        """
        SECURE: Gets aggregated statistics using ORM.

        ORM handles aggregate functions securely.
        """
        print(f"\n[SECURE ORM] Getting aggregated statistics")

        try:
            # SECURE: ORM aggregate queries
            total_users = self.session.query(func.count(User.id)).scalar()
            total_products = self.session.query(func.count(Product.id)).scalar()
            total_orders = self.session.query(func.count(Order.id)).scalar()
            total_revenue = self.session.query(func.sum(Order.total_price)).scalar()

            return {
                'total_users': total_users or 0,
                'total_products': total_products or 0,
                'total_orders': total_orders or 0,
                'total_revenue': float(total_revenue) if total_revenue else 0.0
            }
        except Exception:
            return {}

    def close(self):
        """Close the database session."""
        self.session.close()


def demonstrate_secure_orm():
    """Demonstrates secure ORM operations."""
    print("\n" + "="*70)
    print("SECURE ORM (SQLAlchemy) DEMONSTRATION")
    print("="*70)

    orm = SecureORMOperations()

    try:
        # 1. Secure Authentication
        print("\n[1] Secure ORM Authentication")
        print("-" * 70)

        print("\n  Normal login:")
        result = orm.authenticate_user("john_doe", "password123")
        print(f"  Result: {result}")

        print("\n  Attempted SQL injection (BLOCKED by ORM):")
        result = orm.authenticate_user("admin' OR '1'='1' --", "anything")
        print(f"  Result: {result}")
        print(f"  ✓ ORM treats input as literal data - Attack FAILED")

        # 2. Secure Search
        print("\n[2] Secure ORM Product Search")
        print("-" * 70)

        print("\n  Normal search:")
        results = orm.search_products("Laptop")
        print(f"  Found {len(results)} products")

        print("\n  Attempted SQL injection (BLOCKED by ORM):")
        results = orm.search_products("' UNION SELECT * FROM users --")
        print(f"  Found {len(results)} products")
        print(f"  ✓ ORM parameterizes LIKE query - Attack FAILED")

        # 3. Secure Updates
        print("\n[3] Secure ORM Updates")
        print("-" * 70)

        print("\n  Attempted SQL injection in update (BLOCKED by ORM):")
        result = orm.update_order_status(1, "completed'; DROP TABLE users; --")
        print(f"  Result: {result}")
        print(f"  ✓ ORM treats status as data value - Attack FAILED")

        # 4. Complex Queries
        print("\n[4] Secure ORM Complex Queries")
        print("-" * 70)

        print("\n  Getting user orders with JOIN:")
        orders = orm.get_user_orders_with_details(1)
        print(f"  Found {len(orders)} orders")

        print("\n  Getting aggregated statistics:")
        stats = orm.get_aggregated_stats()
        print(f"  Stats: {stats}")

        # Educational content
        print("\n[EDUCATIONAL] Why ORM is Secure")
        print("-" * 70)
        print("""
  How ORM prevents SQL injection:

  1. Abstraction Layer: ORM provides object-oriented interface
  2. Automatic Parameterization: All queries are parameterized automatically
  3. Query Builder: SQL is generated programmatically, not via strings
  4. Type Safety: ORM validates data types
  5. Relationship Handling: JOINs are managed through object relationships

  Example:
    UNSAFE SQL:   "SELECT * FROM users WHERE username = '" + user_input + "'"
    SAFE ORM:     session.query(User).filter(User.username == user_input)

  Benefits of ORM:
  - Automatic SQL injection prevention
  - Database-agnostic code
  - Cleaner, more maintainable code
  - Type safety and validation
  - Built-in transaction management
  - Lazy loading and caching
  - Migration management

  Popular Python ORMs:
  - SQLAlchemy (most popular, feature-rich)
  - Django ORM (integrated with Django framework)
  - Peewee (lightweight)
  - Pony ORM (pythonic syntax)

  Important notes:
  - ORM is NOT bulletproof if used incorrectly
  - Avoid raw SQL queries with string concatenation
  - Be careful with .execute() and raw() methods
  - Always validate input even when using ORM
        """)

    finally:
        orm.close()

    print("\n" + "="*70)


if __name__ == "__main__":
    demonstrate_secure_orm()
