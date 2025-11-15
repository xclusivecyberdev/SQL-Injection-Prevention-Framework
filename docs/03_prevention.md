# SQL Injection Prevention Techniques

## Table of Contents
1. [Primary Defense: Parameterized Queries](#primary-defense-parameterized-queries)
2. [ORM Frameworks](#orm-frameworks)
3. [Input Validation](#input-validation)
4. [Stored Procedures](#stored-procedures)
5. [Escaping User Input](#escaping-user-input)
6. [Defense in Depth](#defense-in-depth)
7. [What NOT to Do](#what-not-to-do)

## Primary Defense: Parameterized Queries

**This is the #1 most important defense mechanism!**

Parameterized queries (also called prepared statements) separate SQL code from data, making injection impossible.

### How It Works

Instead of:
```python
# ❌ DANGEROUS: String concatenation
query = f"SELECT * FROM users WHERE username = '{username}'"
```

Use:
```python
# ✅ SAFE: Parameterized query
query = "SELECT * FROM users WHERE username = ?"
cursor.execute(query, (username,))
```

### Database-Specific Examples

#### SQLite (Python)
```python
import sqlite3

conn = sqlite3.connect('database.db')
cursor = conn.cursor()

# Use ? placeholders
query = "SELECT * FROM users WHERE username = ? AND password = ?"
cursor.execute(query, (username, password))
```

#### MySQL (Python - mysql-connector)
```python
import mysql.connector

conn = mysql.connector.connect(host='localhost', database='mydb')
cursor = conn.cursor()

# Use %s placeholders (NOT Python string formatting!)
query = "SELECT * FROM users WHERE username = %s AND password = %s"
cursor.execute(query, (username, password))
```

#### PostgreSQL (Python - psycopg2)
```python
import psycopg2

conn = psycopg2.connect("dbname=mydb")
cursor = conn.cursor()

# Use %s placeholders
query = "SELECT * FROM users WHERE username = %s AND password = %s"
cursor.execute(query, (username, password))
```

### Why Parameterized Queries Work

1. **Separation of Code and Data**: SQL structure is defined first, data is added later
2. **Protocol-Level Protection**: Parameters are sent separately to the database
3. **Automatic Escaping**: Database driver handles all special characters
4. **No Interpretation**: User input is NEVER interpreted as SQL code

### Benefits

- ✅ Complete protection against SQL injection
- ✅ Better performance (query plan caching)
- ✅ Cleaner, more readable code
- ✅ Database-independent (mostly)

## ORM Frameworks

Object-Relational Mapping (ORM) frameworks automatically handle parameterization.

### SQLAlchemy (Python)

```python
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

Base = declarative_base()

class User(Base):
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True)
    username = Column(String)
    password = Column(String)

# Safe query
engine = create_engine('sqlite:///db.sqlite')
Session = sessionmaker(bind=engine)
session = Session()

# ORM automatically parameterizes
user = session.query(User).filter(
    User.username == username,
    User.password == password
).first()
```

### Django ORM

```python
from django.db import models

class User(models.Model):
    username = models.CharField(max_length=100)
    password = models.CharField(max_length=100)

# Safe query
user = User.objects.filter(username=username, password=password).first()
```

### Important Notes About ORMs

⚠️ **ORMs are NOT bulletproof!**

Unsafe ORM usage:
```python
# ❌ STILL VULNERABLE
User.objects.raw(f"SELECT * FROM users WHERE username = '{username}'")
User.objects.extra(where=[f"username = '{username}'"])
```

Safe ORM usage:
```python
# ✅ SAFE
User.objects.raw("SELECT * FROM users WHERE username = %s", [username])
User.objects.filter(username=username)
```

## Input Validation

**Important**: Input validation is defense-in-depth, NOT a primary defense!

### Whitelist Approach (Recommended)

```python
def validate_username(username):
    """Allow only alphanumeric and underscore."""
    import re
    if re.match(r'^[a-zA-Z0-9_]+$', username):
        return True
    return False

# Use with parameterized queries
if validate_username(username):
    query = "SELECT * FROM users WHERE username = ?"
    cursor.execute(query, (username,))
```

### Type Validation

```python
def validate_user_id(user_id):
    """Ensure user_id is actually an integer."""
    try:
        user_id = int(user_id)
        if 1 <= user_id <= 999999:
            return user_id
    except ValueError:
        return None

# Use validated input
user_id = validate_user_id(request.get('id'))
if user_id:
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
```

### Why Validation Alone Isn't Enough

- ✗ Blacklists can be bypassed (encoding, obfuscation)
- ✗ May break legitimate input (O'Brien, etc.)
- ✗ Doesn't address the root cause
- ✗ Easy to miss edge cases

## Stored Procedures

Stored procedures can provide additional security when used correctly.

### MySQL Example

```sql
-- Create stored procedure
DELIMITER //
CREATE PROCEDURE authenticate_user(
    IN p_username VARCHAR(50),
    IN p_password VARCHAR(255)
)
BEGIN
    SELECT id, username, email
    FROM users
    WHERE username = p_username
      AND password = p_password
      AND is_active = 1;
END //
DELIMITER ;
```

```python
# Call from Python
cursor.callproc('authenticate_user', ['admin', 'password123'])
for result in cursor.stored_results():
    users = result.fetchall()
```

### Important Notes

⚠️ **Stored procedures are NOT automatically safe!**

Unsafe stored procedure:
```sql
CREATE PROCEDURE unsafe_search(IN search_term VARCHAR(100))
BEGIN
    -- ❌ STILL VULNERABLE
    SET @query = CONCAT('SELECT * FROM products WHERE name LIKE \'%', search_term, '%\'');
    PREPARE stmt FROM @query;
    EXECUTE stmt;
END;
```

Safe stored procedure:
```sql
CREATE PROCEDURE safe_search(IN search_term VARCHAR(100))
BEGIN
    -- ✅ SAFE: Uses parameter
    SELECT * FROM products WHERE name LIKE CONCAT('%', search_term, '%');
END;
```

## Escaping User Input

**⚠️ NOT RECOMMENDED as primary defense!**

Escaping should only be used when parameterized queries are absolutely impossible.

### MySQL
```python
import mysql.connector

username = mysql.connector.escape_string(username)
# Still vulnerable to certain attacks
```

### Why Escaping Is Insufficient

- Database-specific (what works for MySQL may not work for PostgreSQL)
- Easy to forget or implement incorrectly
- Doesn't protect against all injection types
- Context-dependent (different escaping for different contexts)

**Always prefer parameterized queries over escaping!**

## Defense in Depth

Implement multiple layers of security:

### 1. Least Privilege Principle

```sql
-- Create read-only user for application
CREATE USER 'webapp'@'localhost' IDENTIFIED BY 'password';
GRANT SELECT ON mydb.* TO 'webapp'@'localhost';
GRANT INSERT, UPDATE ON mydb.orders TO 'webapp'@'localhost';
-- NO DELETE, DROP, CREATE permissions
```

### 2. Error Handling

```python
try:
    cursor.execute(query, params)
    result = cursor.fetchone()
except Exception as e:
    # ❌ DON'T: Expose detailed errors to users
    # return f"Database error: {str(e)}"

    # ✅ DO: Log details, show generic message
    logger.error(f"Database error: {str(e)}")
    return "An error occurred. Please try again later."
```

### 3. WAF (Web Application Firewall)

- ModSecurity
- AWS WAF
- Cloudflare WAF
- Can block common SQL injection patterns
- NOT a replacement for secure code!

### 4. Regular Security Audits

- Code reviews
- Automated scanning (SAST/DAST)
- Penetration testing
- Vulnerability assessments

### 5. Keep Software Updated

- Database software
- Application frameworks
- Libraries and dependencies
- Operating system

## What NOT to Do

### ❌ String Concatenation
```python
# NEVER DO THIS
query = f"SELECT * FROM users WHERE username = '{username}'"
query = "SELECT * FROM users WHERE username = '" + username + "'"
```

### ❌ Blacklist-Only Filtering
```python
# INSUFFICIENT
if "SELECT" in username or "OR" in username:
    return "Invalid input"
# Can be bypassed with: SeLeCt, %53%45%4c%45%43%54, /**/OR/**/, etc.
```

### ❌ Relying Solely on Client-Side Validation
```javascript
// Client-side validation is easily bypassed
if (/^[a-zA-Z0-9]+$/.test(username)) {
    submitForm();
}
// Attacker can bypass JavaScript entirely
```

### ❌ Using Magic Quotes or addslashes()
```php
// PHP magic_quotes - DEPRECATED AND REMOVED
// addslashes() - INSUFFICIENT
$username = addslashes($username); // DON'T USE
```

### ❌ Trusting Data from Database
```python
# Even data from database can contain injection
# if it was stored from user input
username = get_from_database()

# ❌ STILL VULNERABLE
query = f"SELECT * FROM logs WHERE user = '{username}'"

# ✅ SAFE
query = "SELECT * FROM logs WHERE user = ?"
cursor.execute(query, (username,))
```

## Summary

### ✅ DO
1. **Use parameterized queries (PRIMARY DEFENSE)**
2. Use ORM frameworks correctly
3. Implement input validation (defense-in-depth)
4. Follow principle of least privilege
5. Hide error details from users
6. Keep software updated
7. Regular security audits

### ❌ DON'T
1. Concatenate user input into SQL
2. Rely on blacklist filtering
3. Trust any input (even from database)
4. Expose detailed error messages
5. Use deprecated escaping functions
6. Rely solely on client-side validation
7. Assume ORMs/stored procedures are automatically safe

## Testing Your Defenses

```python
# Test with these inputs
test_inputs = [
    "admin' OR '1'='1' --",
    "admin'--",
    "' UNION SELECT * FROM users--",
    "1' AND '1'='2",
    "'; DROP TABLE users--",
]

# If ANY of these bypass authentication or cause SQL errors,
# you have a vulnerability!
```

## Conclusion

**The Golden Rule**:
> Always use parameterized queries. Never concatenate user input into SQL.

**Everything else is secondary**. Input validation, escaping, WAFs, and stored procedures are additional layers, but parameterized queries are the only reliable primary defense.

## Additional Resources

- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
