"""
SQL Injection Scanner
Automated scanner for detecting SQL injection vulnerabilities.

⚠️ USE ONLY ON AUTHORIZED SYSTEMS ⚠️
"""

import sqlite3
from typing import List, Dict, Any, Callable
from .payload_generator import PayloadGenerator, DatabaseType


class SQLInjectionScanner:
    """
    Automated SQL injection vulnerability scanner.

    Use only on systems you own or have explicit permission to test!
    """

    def __init__(self, db_type: DatabaseType = DatabaseType.SQLITE):
        self.payload_generator = PayloadGenerator(db_type)
        self.vulnerabilities_found = []

    def test_function(self, func: Callable, test_payloads: List[str], func_name: str = "unknown") -> List[Dict[str, Any]]:
        """
        Test a function for SQL injection vulnerabilities.

        Args:
            func: Function to test
            test_payloads: List of payloads to test
            func_name: Name of the function for reporting

        Returns:
            List of vulnerabilities found
        """
        vulnerabilities = []

        for payload in test_payloads:
            try:
                # Test with malicious payload
                result = func(payload)

                # Check for vulnerability indicators
                if self._is_vulnerable(result, payload):
                    vulnerabilities.append({
                        'function': func_name,
                        'payload': payload,
                        'result': str(result)[:200],  # Limit result size
                        'severity': 'HIGH',
                        'type': 'SQL Injection'
                    })

            except Exception as e:
                # Errors might indicate vulnerability
                error_str = str(e)
                if self._is_error_based_vulnerability(error_str):
                    vulnerabilities.append({
                        'function': func_name,
                        'payload': payload,
                        'error': error_str[:200],
                        'severity': 'MEDIUM',
                        'type': 'Error-Based SQL Injection'
                    })

        return vulnerabilities

    def _is_vulnerable(self, result: Any, payload: str) -> bool:
        """Check if result indicates vulnerability."""
        if result is None:
            return False

        # Check for successful authentication bypass
        if isinstance(result, dict):
            if result.get('success') == True and "OR" in payload.upper():
                return True

        # Check for data leakage
        if isinstance(result, (list, tuple)) and len(result) > 0:
            if "UNION" in payload.upper():
                return True

        return False

    def _is_error_based_vulnerability(self, error: str) -> bool:
        """Check if error indicates SQL injection vulnerability."""
        error_lower = error.lower()

        # SQL syntax errors indicate vulnerability
        sql_error_indicators = [
            'syntax error',
            'sql',
            'sqlite',
            'mysql',
            'postgresql',
            'near',
            'unclosed quotation',
            'quoted string',
        ]

        return any(indicator in error_lower for indicator in sql_error_indicators)

    def scan_authentication_function(self, auth_func: Callable, username_param: str = "admin") -> List[Dict[str, Any]]:
        """
        Scan authentication function for SQL injection.

        Args:
            auth_func: Authentication function to test
            username_param: Base username to use

        Returns:
            List of vulnerabilities found
        """
        print(f"\n[SCANNING] Testing authentication function...")

        payloads = self.payload_generator.generate_authentication_bypass_payloads()
        test_inputs = [p['payload'] for p in payloads]

        vulnerabilities = []
        for payload in test_inputs:
            try:
                # Test with payload as username and dummy password
                result = auth_func(payload, "testpassword")

                if isinstance(result, dict) and result.get('success'):
                    vulnerabilities.append({
                        'function': 'authentication',
                        'payload': payload,
                        'result': 'Authentication bypassed',
                        'severity': 'CRITICAL',
                        'type': 'Authentication Bypass'
                    })
                    print(f"  [VULNERABLE] Bypass detected: {payload}")

            except Exception as e:
                if self._is_error_based_vulnerability(str(e)):
                    vulnerabilities.append({
                        'function': 'authentication',
                        'payload': payload,
                        'error': str(e)[:100],
                        'severity': 'HIGH',
                        'type': 'Error-Based Vulnerability'
                    })

        return vulnerabilities

    def generate_report(self, vulnerabilities: List[Dict[str, Any]]) -> str:
        """Generate a report of found vulnerabilities."""
        report = []
        report.append("\n" + "="*70)
        report.append("SQL INJECTION VULNERABILITY SCAN REPORT")
        report.append("="*70)

        if not vulnerabilities:
            report.append("\n✓ No vulnerabilities detected!")
            report.append("\nNote: This doesn't guarantee the code is secure.")
            report.append("Always use parameterized queries as primary defense.")
        else:
            report.append(f"\n⚠️  VULNERABILITIES FOUND: {len(vulnerabilities)}")

            # Group by severity
            critical = [v for v in vulnerabilities if v.get('severity') == 'CRITICAL']
            high = [v for v in vulnerabilities if v.get('severity') == 'HIGH']
            medium = [v for v in vulnerabilities if v.get('severity') == 'MEDIUM']

            if critical:
                report.append(f"\n[CRITICAL] {len(critical)} critical vulnerabilities")
                for i, vuln in enumerate(critical, 1):
                    report.append(f"\n  {i}. {vuln.get('type', 'Unknown')}")
                    report.append(f"     Function: {vuln.get('function', 'N/A')}")
                    report.append(f"     Payload: {vuln.get('payload', 'N/A')}")

            if high:
                report.append(f"\n[HIGH] {len(high)} high-severity vulnerabilities")
                for i, vuln in enumerate(high, 1):
                    report.append(f"\n  {i}. {vuln.get('type', 'Unknown')}")
                    report.append(f"     Payload: {vuln.get('payload', 'N/A')[:50]}")

            if medium:
                report.append(f"\n[MEDIUM] {len(medium)} medium-severity vulnerabilities")

            report.append("\n" + "-"*70)
            report.append("RECOMMENDATIONS:")
            report.append("-"*70)
            report.append("""
  1. Use parameterized queries/prepared statements (PRIMARY FIX)
  2. Use ORM frameworks with proper configuration
  3. Implement input validation (defense-in-depth)
  4. Apply principle of least privilege
  5. Don't expose detailed error messages
  6. Use stored procedures where appropriate
  7. Implement WAF (Web Application Firewall)
  8. Regular security audits and code reviews
            """)

        report.append("\n" + "="*70)

        return "\n".join(report)


def main():
    """Demonstrate the scanner."""
    from pathlib import Path
    import sys

    # Add parent directory to path
    sys.path.insert(0, str(Path(__file__).parent.parent.parent))

    from src.vulnerable.classic_sqli import VulnerableUserAuth
    from src.safe.parameterized_queries import SecureUserAuth

    print("\n" + "="*70)
    print("SQL INJECTION SCANNER DEMONSTRATION")
    print("="*70)

    scanner = SQLInjectionScanner()

    # Test vulnerable function
    print("\n[TEST 1] Scanning VULNERABLE authentication function...")
    print("-" * 70)
    vulnerable_auth = VulnerableUserAuth()
    vuln_results = scanner.scan_authentication_function(vulnerable_auth.login)

    print(f"\nVulnerabilities found: {len(vuln_results)}")
    for vuln in vuln_results[:3]:  # Show first 3
        print(f"  - {vuln['type']}: {vuln['payload']}")

    # Test secure function
    print("\n[TEST 2] Scanning SECURE authentication function...")
    print("-" * 70)
    secure_auth = SecureUserAuth()
    secure_results = scanner.scan_authentication_function(secure_auth.login)

    print(f"\nVulnerabilities found: {len(secure_results)}")

    # Generate reports
    print("\n" + "="*70)
    print("VULNERABLE CODE REPORT")
    print(scanner.generate_report(vuln_results))

    print("\n" + "="*70)
    print("SECURE CODE REPORT")
    print(scanner.generate_report(secure_results))


if __name__ == "__main__":
    main()
