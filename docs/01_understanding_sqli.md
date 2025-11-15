# Understanding SQL Injection

## Table of Contents
1. [What is SQL Injection?](#what-is-sql-injection)
2. [How Does It Work?](#how-does-it-work)
3. [Why Is It Dangerous?](#why-is-it-dangerous)
4. [Real-World Impact](#real-world-impact)
5. [Basic Example](#basic-example)

## What is SQL Injection?

SQL Injection (SQLi) is a web security vulnerability that allows an attacker to interfere with the queries that an application makes to its database. It is one of the most common and dangerous web application vulnerabilities.

### OWASP Top 10
SQL Injection consistently ranks in the OWASP Top 10 most critical web application security risks. As of 2021, it falls under **A03:2021 – Injection**.

## How Does It Work?

SQL Injection occurs when:

1. **User input is not properly validated or sanitized**
2. **User input is directly concatenated into SQL queries**
3. **The database executes the malicious SQL code**

### The Attack Flow

```
User Input → Application → SQL Query → Database
    ↓
Malicious
  SQL
    ↓
Query Manipulation → Unauthorized Access
```

## Why Is It Dangerous?

SQL Injection can allow attackers to:

1. **Bypass Authentication**
   - Login as any user without knowing passwords
   - Gain administrative access

2. **Extract Sensitive Data**
   - Steal usernames and passwords
   - Access personal information
   - Download entire databases

3. **Modify or Delete Data**
   - Change prices in e-commerce sites
   - Delete records
   - Corrupt databases

4. **Execute Administrative Operations**
   - Drop tables
   - Create new users
   - Modify permissions

5. **Compromise the Entire Server**
   - Execute operating system commands (in some cases)
   - Read/write files on the server
   - Establish backdoors

## Real-World Impact

### Notable SQL Injection Attacks

1. **TalkTalk (2015)**
   - 157,000 customers affected
   - £400,000 fine
   - Cost: £77 million

2. **Heartland Payment Systems (2008)**
   - 130 million credit cards exposed
   - Cost: $140 million in settlements

3. **Sony Pictures (2011)**
   - 1 million user accounts compromised
   - Personal information leaked

4. **LinkedIn (2012)**
   - 6.5 million password hashes stolen
   - Mass credential stuffing attacks

### Statistics

- **Annual cost of SQL injection attacks**: $71,600 per incident (average)
- **Time to detect**: Average of 196 days
- **Percentage of web applications vulnerable**: ~65% (in various studies)
- **Data breaches caused by injection**: ~20-30% of all breaches

## Basic Example

### Vulnerable Code

```python
def login(username, password):
    # VULNERABLE: String concatenation
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"

    cursor.execute(query)
    return cursor.fetchone()
```

### Normal Use
```
Input:
  username = "john"
  password = "secret123"

Query:
  SELECT * FROM users WHERE username = 'john' AND password = 'secret123'

Result: ✓ Works as intended
```

### Malicious Use
```
Input:
  username = "admin' OR '1'='1' --"
  password = "anything"

Query:
  SELECT * FROM users WHERE username = 'admin' OR '1'='1' --' AND password = 'anything'

Breakdown:
  - username = 'admin' (first condition)
  - OR (logical operator)
  - '1'='1' (always true condition)
  - -- (SQL comment, ignores rest)

Result: ✗ Authentication bypassed!
```

### How the Attack Works

1. **User enters**: `admin' OR '1'='1' --`
2. **Query becomes**: `SELECT * FROM users WHERE username = 'admin' OR '1'='1' --' AND password = 'anything'`
3. **Parsed as**:
   - `WHERE username = 'admin'` (might be false)
   - `OR '1'='1'` (always TRUE)
   - `-- ...` (rest is commented out)
4. **Result**: WHERE clause is always TRUE
5. **Outcome**: Returns first user (usually admin)

## Key Concepts

### 1. Injection Points
Any place where user input goes into a SQL query:
- Login forms (username, password)
- Search boxes
- URL parameters
- Form fields
- HTTP headers (less common)
- Cookies (less common)

### 2. SQL Comments
Different databases use different comment syntax:
- MySQL: `--`, `#`, `/* */`
- PostgreSQL: `--`, `/* */`
- SQL Server: `--`, `/* */`
- Oracle: `--`, `/* */`

### 3. Query Structure
Understanding SQL syntax helps identify vulnerabilities:
```sql
SELECT column FROM table WHERE condition
INSERT INTO table (columns) VALUES (values)
UPDATE table SET column = value WHERE condition
DELETE FROM table WHERE condition
```

## Next Steps

Now that you understand what SQL injection is and how it works, proceed to:
- [Types of SQL Injection](02_sqli_types.md) - Learn about different attack techniques
- [Prevention Techniques](03_prevention.md) - Discover how to protect your applications
- [Testing for SQL Injection](06_testing.md) - Learn to test for vulnerabilities

## Summary

**SQL Injection is dangerous because:**
- It's easy to exploit
- It's common in web applications
- The impact can be catastrophic
- It can lead to complete system compromise

**The root cause:**
- Treating user input as trusted SQL code
- Not using parameterized queries
- Poor input validation

**The solution:**
- Always use parameterized queries/prepared statements
- Never concatenate user input into SQL queries
- Implement defense-in-depth strategies

## Additional Resources

- [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
- [SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
