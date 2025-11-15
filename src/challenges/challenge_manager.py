"""
Challenge Manager
Manages SQL injection challenges with progressive difficulty.
"""

import sqlite3
from enum import Enum
from pathlib import Path
from typing import Dict, Any, List, Optional


class DifficultyLevel(Enum):
    """Challenge difficulty levels."""
    BASIC = "basic"
    INTERMEDIATE = "intermediate"
    ADVANCED = "advanced"
    EXPERT = "expert"


class Challenge:
    """Represents a single SQL injection challenge."""

    def __init__(self, id: str, title: str, description: str, difficulty: DifficultyLevel,
                 vulnerable_code: str, secure_code: str, hints: List[str], solution: str):
        self.id = id
        self.title = title
        self.description = description
        self.difficulty = difficulty
        self.vulnerable_code = vulnerable_code
        self.secure_code = secure_code
        self.hints = hints
        self.solution = solution
        self.completed = False

    def to_dict(self) -> Dict[str, Any]:
        """Convert challenge to dictionary."""
        return {
            'id': self.id,
            'title': self.title,
            'description': self.description,
            'difficulty': self.difficulty.value,
            'completed': self.completed
        }


class ChallengeManager:
    """Manages all SQL injection challenges."""

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).parent.parent.parent / "data" / "sample.db"
        self.db_path = str(db_path)
        self.challenges = self._initialize_challenges()
        self.current_challenge = None

    def _initialize_challenges(self) -> Dict[str, Challenge]:
        """Initialize all challenges."""
        challenges = {}

        # BASIC LEVEL CHALLENGES
        challenges['basic_01'] = Challenge(
            id='basic_01',
            title='Basic Authentication Bypass',
            description="""
You're faced with a login form that's vulnerable to SQL injection.
The goal is to bypass authentication and login as the admin user.

Vulnerable code:
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"

Your task: Find a way to login without knowing the password.
            """,
            difficulty=DifficultyLevel.BASIC,
            vulnerable_code="""
def login(username, password):
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    return cursor.fetchone()
            """,
            secure_code="""
def login(username, password):
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    cursor.execute(query, (username, password))
    return cursor.fetchone()
            """,
            hints=[
                "Think about how SQL evaluates conditions with OR",
                "What happens if you make the WHERE clause always true?",
                "Try: admin' OR '1'='1' --",
                "The -- comments out the rest of the query"
            ],
            solution="""
Solution: admin' OR '1'='1' --

Explanation:
1. The single quote (') closes the username string
2. OR '1'='1' adds a condition that's always true
3. -- comments out the password check
4. Final query: SELECT * FROM users WHERE username = 'admin' OR '1'='1' --' AND password = ''
5. This returns the admin user without checking the password!

Prevention: Use parameterized queries with ? placeholders.
            """
        )

        challenges['basic_02'] = Challenge(
            id='basic_02',
            title='Simple Data Extraction',
            description="""
A product search function is vulnerable to SQL injection.
Extract the list of all usernames from the users table.

Vulnerable code:
    query = f"SELECT * FROM products WHERE name LIKE '%{search_term}%'"

Your task: Use UNION to extract data from the users table.
            """,
            difficulty=DifficultyLevel.BASIC,
            vulnerable_code="""
def search_products(search_term):
    query = f"SELECT * FROM products WHERE name LIKE '%{search_term}%'"
    cursor.execute(query)
    return cursor.fetchall()
            """,
            secure_code="""
def search_products(search_term):
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor.execute(query, (f'%{search_term}%',))
    return cursor.fetchall()
            """,
            hints=[
                "You need to match the number of columns in the products table",
                "Use UNION SELECT to combine results from users table",
                "Try: ' UNION SELECT id, username, password, email, role, 0 FROM users --",
                "You may need to adjust the number of columns"
            ],
            solution="""
Solution: ' UNION SELECT id, username, password, email, role, 0 FROM users --

Explanation:
1. Close the LIKE clause with '
2. UNION combines results from two queries
3. SELECT columns from users table (must match column count)
4. -- comments out the rest
5. The query returns both products AND user data!

Prevention: Use parameterized queries and limit database permissions.
            """
        )

        # INTERMEDIATE LEVEL CHALLENGES
        challenges['intermediate_01'] = Challenge(
            id='intermediate_01',
            title='Blind SQL Injection',
            description="""
The application only returns TRUE or FALSE, no actual data.
Extract the admin password character by character using blind injection.

Vulnerable code:
    query = f"SELECT COUNT(*) FROM users WHERE username = '{username}'"
    return cursor.fetchone()[0] > 0

Your task: Determine if the first character of admin's password is 'a'.
            """,
            difficulty=DifficultyLevel.INTERMEDIATE,
            vulnerable_code="""
def user_exists(username):
    query = f"SELECT COUNT(*) FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()[0] > 0
            """,
            secure_code="""
def user_exists(username):
    query = "SELECT COUNT(*) FROM users WHERE username = ?"
    cursor.execute(query, (username,))
    return cursor.fetchone()[0] > 0
            """,
            hints=[
                "Use AND to add conditions to the query",
                "Use SUBSTR() or SUBSTRING() to extract characters",
                "Try: admin' AND SUBSTR(password, 1, 1) = 'a' --",
                "Repeat for each position and character"
            ],
            solution="""
Solution: admin' AND SUBSTR(password, 1, 1) = 'a' --

Explanation:
1. This checks if first character of admin's password is 'a'
2. If result is TRUE, the character matches
3. If FALSE, try the next character (b, c, d, ...)
4. Repeat for each position: SUBSTR(password, 2, 1), SUBSTR(password, 3, 1), etc.
5. Eventually you extract the entire password!

Full attack process:
- Test length: admin' AND LENGTH(password) = 8 --
- Extract char 1: admin' AND SUBSTR(password, 1, 1) = 'a' --
- Extract char 2: admin' AND SUBSTR(password, 2, 1) = 'd' --
- Continue until password is fully extracted

Prevention: Use parameterized queries. Blind injection is harder to exploit
but still dangerous!
            """
        )

        challenges['intermediate_02'] = Challenge(
            id='intermediate_02',
            title='Second-Order SQL Injection',
            description="""
You can register a user with any username. The username is stored safely.
However, when viewing your profile, the username is used in an unsafe query!

Registration (SAFE):
    query = "INSERT INTO users (username, password) VALUES (?, ?)"

Profile View (VULNERABLE):
    query = f"SELECT * FROM logs WHERE user = '{username}'"

Your task: Register a user that will extract data when viewing the profile.
            """,
            difficulty=DifficultyLevel.INTERMEDIATE,
            vulnerable_code="""
# Registration - SAFE
def register(username, password):
    query = "INSERT INTO users (username, password) VALUES (?, ?)"
    cursor.execute(query, (username, password))

# Profile view - VULNERABLE
def get_user_logs(username):
    query = f"SELECT * FROM logs WHERE user = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()
            """,
            secure_code="""
def register(username, password):
    query = "INSERT INTO users (username, password) VALUES (?, ?)"
    cursor.execute(query, (username, password))

def get_user_logs(username):
    query = "SELECT * FROM logs WHERE user = ?"
    cursor.execute(query, (username,))
    return cursor.fetchall()
            """,
            hints=[
                "The injection happens when viewing the profile, not during registration",
                "Register with username: admin' UNION SELECT * FROM users --",
                "When profile is viewed, this username is used in the query",
                "The malicious SQL executes in the second query"
            ],
            solution="""
Solution: Register with username: admin' UNION SELECT * FROM users --

Explanation:
1. Registration safely stores: admin' UNION SELECT * FROM users --
2. This seems harmless during registration (parameterized query)
3. When viewing profile, the username is retrieved and used:
   SELECT * FROM logs WHERE user = 'admin' UNION SELECT * FROM users --'
4. The UNION SELECT executes, exposing user data!

This is called Second-Order injection:
- First query: Data is safely stored
- Second query: Data is used unsafely
- Attack is "stored" and executes later

Prevention: ALWAYS use parameterized queries, even with database data!
Never trust any data, even from your own database.
            """
        )

        # ADVANCED LEVEL CHALLENGES
        challenges['advanced_01'] = Challenge(
            id='advanced_01',
            title='WAF Bypass',
            description="""
A Web Application Firewall (WAF) blocks common SQL injection patterns.
Blocked keywords: SELECT, UNION, OR, AND, --, #

Your task: Bypass authentication despite the WAF.
            """,
            difficulty=DifficultyLevel.ADVANCED,
            vulnerable_code="""
def waf_filter(input_str):
    blocked = ['SELECT', 'UNION', 'OR', 'AND', '--', '#']
    for keyword in blocked:
        if keyword in input_str.upper():
            raise Exception("WAF: Blocked suspicious input")
    return input_str

def login(username, password):
    username = waf_filter(username)
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    return cursor.fetchone()
            """,
            secure_code="""
def login(username, password):
    # No amount of filtering replaces parameterized queries!
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    cursor.execute(query, (username, password))
    return cursor.fetchone()
            """,
            hints=[
                "Think about case sensitivity: Or, oR, UnIoN",
                "URL encoding: %4f%52 = OR",
                "Double encoding: %254f%2552",
                "Concatenation: SEL' + 'ECT",
                "Comments can be bypassed: /*!UNION*/ or /**/OR/**/"
            ],
            solution="""
Several bypass techniques:

1. Case variation (if WAF is case-sensitive):
   admin' oR '1'='1' /*

2. Comment-based bypass:
   admin' /*!50000OR*/ '1'='1' /*

3. URL encoding:
   admin' %4f%52 '1'='1' /*

4. Whitespace manipulation:
   admin'/**/oR/**/.'1'='1'/*

5. Alternative syntax:
   admin'||'1'='1'/*   (|| is concatenation/OR in some DBs)

Key lesson: Blacklist-based filtering CANNOT stop SQL injection!
There are infinite bypass techniques. Use parameterized queries!

Prevention: Don't rely on filtering. Use parameterized queries.
They work at the protocol level and can't be bypassed.
            """
        )

        return challenges

    def get_challenge(self, challenge_id: str) -> Optional[Challenge]:
        """Get a specific challenge."""
        return self.challenges.get(challenge_id)

    def get_challenges_by_difficulty(self, difficulty: DifficultyLevel) -> List[Challenge]:
        """Get all challenges for a difficulty level."""
        return [c for c in self.challenges.values() if c.difficulty == difficulty]

    def get_all_challenges(self) -> List[Challenge]:
        """Get all challenges."""
        return list(self.challenges.values())

    def mark_completed(self, challenge_id: str):
        """Mark a challenge as completed."""
        if challenge_id in self.challenges:
            self.challenges[challenge_id].completed = True

    def get_progress(self) -> Dict[str, int]:
        """Get completion progress."""
        total = len(self.challenges)
        completed = sum(1 for c in self.challenges.values() if c.completed)

        return {
            'total': total,
            'completed': completed,
            'percentage': (completed / total * 100) if total > 0 else 0
        }


def main():
    """Demonstrate challenge manager."""
    print("\n" + "="*70)
    print("SQL INJECTION CHALLENGES")
    print("="*70)

    manager = ChallengeManager()

    for difficulty in DifficultyLevel:
        challenges = manager.get_challenges_by_difficulty(difficulty)
        print(f"\n[{difficulty.value.upper()}] - {len(challenges)} challenges")
        print("-" * 70)

        for challenge in challenges:
            print(f"\n  {challenge.id}: {challenge.title}")
            print(f"  {challenge.description[:100]}...")

    progress = manager.get_progress()
    print(f"\n\nProgress: {progress['completed']}/{progress['total']} ({progress['percentage']:.1f}%)")


if __name__ == "__main__":
    main()
