"""
Safe Implementation Examples Module
Contains secure code examples demonstrating SQL injection prevention.

✅ These examples show PROPER techniques for preventing SQL injection.
"""

from .parameterized_queries import (
    SecureUserAuth,
    SecureProductSearch,
    SecureOrderManagement
)
from .orm_examples import (
    User,
    Product,
    Order,
    Log,
    SecureORMOperations
)
from .stored_procedures import SecureStoredProcedures

__all__ = [
    'SecureUserAuth',
    'SecureProductSearch',
    'SecureOrderManagement',
    'User',
    'Product',
    'Order',
    'Log',
    'SecureORMOperations',
    'SecureStoredProcedures',
]
