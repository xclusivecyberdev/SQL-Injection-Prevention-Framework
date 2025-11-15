"""
SQL Injection Fuzzer
Automated fuzzing tool for finding SQL injection vulnerabilities.

⚠️ USE ONLY ON AUTHORIZED SYSTEMS ⚠️
"""

import random
import string
from typing import List, Callable, Dict, Any


class SQLInjectionFuzzer:
    """
    Fuzzer for discovering SQL injection vulnerabilities.

    Generates random and semi-random inputs to test application robustness.
    """

    def __init__(self):
        self.sql_keywords = [
            'SELECT', 'UNION', 'INSERT', 'UPDATE', 'DELETE', 'DROP',
            'CREATE', 'ALTER', 'WHERE', 'FROM', 'AND', 'OR'
        ]

        self.sql_operators = ['=', '>', '<', '>=', '<=', '!=', 'LIKE']
        self.sql_comments = ['--', '#', '/*', '*/']
        self.quotes = ["'", '"', '`']
        self.special_chars = [';', '\\', '%', '_', '*']

    def generate_random_payloads(self, count: int = 100) -> List[str]:
        """Generate random payloads for fuzzing."""
        payloads = []

        for _ in range(count):
            payload_type = random.choice(['keyword', 'operator', 'quote', 'comment', 'mixed'])

            if payload_type == 'keyword':
                payload = self._generate_keyword_payload()
            elif payload_type == 'operator':
                payload = self._generate_operator_payload()
            elif payload_type == 'quote':
                payload = self._generate_quote_payload()
            elif payload_type == 'comment':
                payload = self._generate_comment_payload()
            else:
                payload = self._generate_mixed_payload()

            payloads.append(payload)

        return payloads

    def _generate_keyword_payload(self) -> str:
        """Generate payload with SQL keywords."""
        keyword = random.choice(self.sql_keywords)
        variations = [
            f"' {keyword} --",
            f"1' {keyword} '1",
            f"'; {keyword} --",
            f"' OR {keyword}",
        ]
        return random.choice(variations)

    def _generate_operator_payload(self) -> str:
        """Generate payload with SQL operators."""
        operator = random.choice(self.sql_operators)
        num1 = random.randint(1, 100)
        num2 = random.randint(1, 100)
        return f"' {operator} {num1} OR {num2}{operator}{num2} --"

    def _generate_quote_payload(self) -> str:
        """Generate payload with various quote combinations."""
        quote = random.choice(self.quotes)
        return f"{quote} OR {quote}1{quote}={quote}1"

    def _generate_comment_payload(self) -> str:
        """Generate payload with SQL comments."""
        comment = random.choice(self.sql_comments)
        return f"admin' {comment}"

    def _generate_mixed_payload(self) -> str:
        """Generate complex mixed payload."""
        parts = [
            random.choice(self.quotes),
            random.choice(['OR', 'AND']),
            random.choice(self.quotes),
            str(random.randint(1, 9)),
            random.choice(self.quotes),
            random.choice(self.sql_operators),
            random.choice(self.quotes),
            str(random.randint(1, 9)),
            random.choice(self.quotes),
            random.choice(self.sql_comments)
        ]
        return ''.join(parts)

    def fuzz_function(self, func: Callable, iterations: int = 50) -> Dict[str, Any]:
        """
        Fuzz a function with random payloads.

        Args:
            func: Function to fuzz
            iterations: Number of fuzzing iterations

        Returns:
            Fuzzing results
        """
        payloads = self.generate_random_payloads(iterations)
        crashes = []
        errors = []
        suspicious = []

        for payload in payloads:
            try:
                result = func(payload)

                # Check for suspicious behavior
                if result and isinstance(result, dict):
                    if result.get('success'):
                        suspicious.append({
                            'payload': payload,
                            'result': result
                        })

            except Exception as e:
                error_str = str(e).lower()

                # Check if it's a crash or SQL error
                if any(kw in error_str for kw in ['sql', 'syntax', 'sqlite', 'mysql']):
                    errors.append({
                        'payload': payload,
                        'error': str(e)
                    })
                else:
                    crashes.append({
                        'payload': payload,
                        'error': str(e)
                    })

        return {
            'total_tests': iterations,
            'crashes': crashes,
            'sql_errors': errors,
            'suspicious_results': suspicious,
            'success_rate': (iterations - len(crashes) - len(errors)) / iterations * 100
        }


def main():
    """Demonstrate the fuzzer."""
    print("\n" + "="*70)
    print("SQL INJECTION FUZZER DEMONSTRATION")
    print("="*70)

    fuzzer = SQLInjectionFuzzer()

    print("\n[PAYLOAD GENERATION]")
    print("-" * 70)
    print("Generating 10 random payloads:\n")

    for i, payload in enumerate(fuzzer.generate_random_payloads(10), 1):
        print(f"  {i}. {payload}")

    print("\n" + "="*70)


if __name__ == "__main__":
    main()
