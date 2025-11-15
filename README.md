# SQL Injection Prevention Framework

A comprehensive educational framework for understanding SQL injection vulnerabilities and learning prevention techniques.

## Overview

This framework provides a hands-on learning environment to understand SQL injection attacks and how to prevent them. It includes vulnerable code examples, secure implementations, automated testing tools, and interactive challenges.

## Features

- **Vulnerable Code Examples**: Demonstrations of various SQL injection types
  - Classic SQL Injection
  - Blind SQL Injection
  - Time-Based SQL Injection
  - Union-Based SQL Injection
  - Error-Based SQL Injection
  - Second-Order SQL Injection

- **Safe Implementation Examples**:
  - Parameterized Queries
  - ORM Usage (SQLAlchemy)
  - Stored Procedures
  - Input Validation & Sanitization

- **Automated Testing Tools**:
  - SQL Injection Vulnerability Scanner
  - Payload Generator
  - Automated Test Suite

- **Interactive Challenges**:
  - DVWA-style progressive difficulty levels
  - Step-by-step solutions and explanations
  - Real-world scenarios

- **Comparison Dashboard**:
  - Before/After code comparisons
  - Visual attack demonstrations
  - Performance metrics

## Project Structure

```
SQL-Injection-Prevention-Framework/
├── src/
│   ├── vulnerable/          # Vulnerable code examples
│   ├── safe/               # Secure implementation examples
│   ├── validation/         # Input validation and sanitization
│   ├── testing/            # Automated testing tools
│   ├── challenges/         # Interactive challenges
│   └── dashboard/          # Web-based dashboard
├── docs/                   # Educational materials
├── examples/               # Example applications
├── tests/                  # Test suite
├── data/                   # Sample databases
└── README.md
```

## Installation

### Prerequisites
- Python 3.8 or higher
- pip package manager

### Setup

```bash
# Clone the repository
git clone https://github.com/xclusivecyberdev/SQL-Injection-Prevention-Framework.git
cd SQL-Injection-Prevention-Framework

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Initialize the database
python -m src.init_db
```

## Quick Start

### Running Vulnerable Examples

```python
from src.vulnerable.classic_sqli import VulnerableUserAuth

# UNSAFE: Demonstrates SQL injection vulnerability
auth = VulnerableUserAuth()
result = auth.login("admin' OR '1'='1", "anything")
```

### Running Safe Examples

```python
from src.safe.parameterized_queries import SecureUserAuth

# SAFE: Uses parameterized queries
auth = SecureUserAuth()
result = auth.login("admin", "password123")
```

### Running the Dashboard

```bash
python -m src.dashboard.app
# Visit http://localhost:5000
```

### Running Challenges

```bash
python -m src.challenges.cli
```

### Running Automated Tests

```bash
# Test for SQL injection vulnerabilities
python -m src.testing.scanner --target examples/vulnerable_app.py

# Run full test suite
pytest tests/
```

## Educational Materials

Comprehensive guides are available in the `docs/` directory:

- [Understanding SQL Injection](docs/01_understanding_sqli.md)
- [Types of SQL Injection](docs/02_sqli_types.md)
- [Prevention Techniques](docs/03_prevention.md)
- [Input Validation Best Practices](docs/04_input_validation.md)
- [ORM Security](docs/05_orm_security.md)
- [Testing for SQL Injection](docs/06_testing.md)

## Challenges

Progressive difficulty levels:

1. **Basic**: Simple SQL injection in login form
2. **Intermediate**: Blind SQL injection
3. **Advanced**: Time-based and second-order injection
4. **Expert**: WAF bypass and complex scenarios

Each challenge includes:
- Vulnerable application
- Hints system
- Step-by-step solution
- Explanation of the vulnerability
- Secure code implementation

## Security Warning

⚠️ **IMPORTANT**: This framework contains intentionally vulnerable code for educational purposes only.

- **DO NOT** deploy any vulnerable code to production environments
- Use only in isolated, controlled environments
- Intended for authorized security testing and learning only
- Follow responsible disclosure practices

## Contributing

Contributions are welcome! Please read our contributing guidelines before submitting PRs.

## License

MIT License - see LICENSE file for details

## Disclaimer

This tool is provided for educational purposes only. The authors are not responsible for any misuse or damage caused by this program. Always obtain proper authorization before testing systems you do not own.

## Resources

- [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [OWASP Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)

## Contact

For questions or feedback, please open an issue on GitHub.
