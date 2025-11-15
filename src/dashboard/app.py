"""
Flask Dashboard Application
Web-based interface for comparing vulnerable and secure code.
"""

from flask import Flask, render_template_string, jsonify, request
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.vulnerable.classic_sqli import VulnerableUserAuth, VulnerableProductSearch
from src.safe.parameterized_queries import SecureUserAuth, SecureProductSearch
from src.testing.scanner import SQLInjectionScanner
from src.testing.payload_generator import PayloadGenerator, DatabaseType


HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>SQL Injection Prevention Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }
        .container {
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            border-radius: 10px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            overflow: hidden;
        }
        header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }
        h1 { font-size: 2.5em; margin-bottom: 10px; }
        .subtitle { opacity: 0.9; font-size: 1.1em; }
        .content { padding: 30px; }
        .tabs {
            display: flex;
            gap: 10px;
            margin-bottom: 30px;
            border-bottom: 2px solid #eee;
        }
        .tab {
            padding: 15px 30px;
            cursor: pointer;
            border: none;
            background: none;
            font-size: 1em;
            color: #666;
            transition: all 0.3s;
        }
        .tab:hover { color: #667eea; }
        .tab.active {
            color: #667eea;
            border-bottom: 3px solid #667eea;
            font-weight: bold;
        }
        .tab-content { display: none; }
        .tab-content.active { display: block; }
        .comparison {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
            margin: 20px 0;
        }
        .code-panel {
            background: #f8f9fa;
            border-radius: 8px;
            padding: 20px;
            border: 2px solid #e0e0e0;
        }
        .code-panel.vulnerable {
            border-color: #ff6b6b;
            background: #fff5f5;
        }
        .code-panel.secure {
            border-color: #51cf66;
            background: #f3faf5;
        }
        .code-panel h3 {
            margin-bottom: 15px;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .badge {
            padding: 5px 15px;
            border-radius: 20px;
            font-size: 0.8em;
            font-weight: bold;
        }
        .badge.vulnerable {
            background: #ff6b6b;
            color: white;
        }
        .badge.secure {
            background: #51cf66;
            color: white;
        }
        pre {
            background: #2d2d2d;
            color: #f8f8f2;
            padding: 15px;
            border-radius: 5px;
            overflow-x: auto;
            font-size: 0.9em;
            line-height: 1.5;
        }
        .test-section {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            margin: 20px 0;
        }
        .test-input {
            width: 100%;
            padding: 12px;
            margin: 10px 0;
            border: 2px solid #ddd;
            border-radius: 5px;
            font-size: 1em;
        }
        .test-button {
            padding: 12px 30px;
            background: #667eea;
            color: white;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            font-size: 1em;
            transition: all 0.3s;
        }
        .test-button:hover {
            background: #764ba2;
            transform: translateY(-2px);
        }
        .result {
            margin-top: 20px;
            padding: 15px;
            border-radius: 5px;
            display: none;
        }
        .result.success {
            background: #d4edda;
            border: 1px solid #c3e6cb;
            color: #155724;
        }
        .result.error {
            background: #f8d7da;
            border: 1px solid #f5c6cb;
            color: #721c24;
        }
        .payload-list {
            max-height: 400px;
            overflow-y: auto;
        }
        .payload-item {
            background: white;
            padding: 15px;
            margin: 10px 0;
            border-radius: 5px;
            border-left: 4px solid #667eea;
        }
        .payload-item strong { color: #667eea; }
        footer {
            background: #2d2d2d;
            color: white;
            padding: 20px;
            text-align: center;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>⚡ SQL Injection Prevention Dashboard</h1>
            <p class="subtitle">Interactive Learning Platform for SQL Security</p>
        </header>

        <div class="content">
            <div class="tabs">
                <button class="tab active" onclick="showTab('comparison')">Code Comparison</button>
                <button class="tab" onclick="showTab('testing')">Live Testing</button>
                <button class="tab" onclick="showTab('payloads')">Attack Payloads</button>
                <button class="tab" onclick="showTab('resources')">Resources</button>
            </div>

            <!-- Code Comparison Tab -->
            <div id="comparison" class="tab-content active">
                <h2>Vulnerable vs Secure Code</h2>
                <p style="margin: 15px 0; color: #666;">
                    Compare vulnerable and secure implementations side-by-side.
                </p>

                <div class="comparison">
                    <div class="code-panel vulnerable">
                        <h3>
                            <span>❌ Vulnerable Code</span>
                            <span class="badge vulnerable">DANGEROUS</span>
                        </h3>
                        <pre>def login(username, password):
    conn = sqlite3.connect('db.db')
    cursor = conn.cursor()

    # ❌ VULNERABLE: String concatenation
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"

    cursor.execute(query)
    result = cursor.fetchone()
    conn.close()

    return result is not None

# Attack example:
username = "admin' OR '1'='1' --"
password = "anything"
# Query becomes:
# SELECT * FROM users WHERE username = 'admin' OR '1'='1' --' AND password = 'anything'
# The OR '1'='1' makes it always true!
</pre>
                    </div>

                    <div class="code-panel secure">
                        <h3>
                            <span>✅ Secure Code</span>
                            <span class="badge secure">PROTECTED</span>
                        </h3>
                        <pre>def login(username, password):
    conn = sqlite3.connect('db.db')
    cursor = conn.cursor()

    # ✅ SECURE: Parameterized query
    query = "SELECT * FROM users WHERE username = ? AND password = ?"

    cursor.execute(query, (username, password))
    result = cursor.fetchone()
    conn.close()

    return result is not None

# Attack attempt:
username = "admin' OR '1'='1' --"
password = "anything"
# Parameters are treated as data, not SQL code
# The attack fails - query looks for literal username "admin' OR '1'='1' --"
</pre>
                    </div>
                </div>

                <div style="background: #fff3cd; padding: 20px; border-radius: 8px; margin-top: 20px; border-left: 4px solid #ffc107;">
                    <h3>🔑 Key Takeaway</h3>
                    <p style="margin-top: 10px;">
                        <strong>Always use parameterized queries (prepared statements).</strong>
                        They separate SQL code from data, making injection impossible.
                        Never concatenate user input into SQL queries!
                    </p>
                </div>
            </div>

            <!-- Live Testing Tab -->
            <div id="testing" class="tab-content">
                <h2>Live Testing Environment</h2>
                <p style="margin: 15px 0; color: #666;">
                    Test SQL injection attacks in a safe, controlled environment.
                </p>

                <div class="test-section">
                    <h3>Try an SQL Injection Attack</h3>
                    <p>Enter credentials to test both vulnerable and secure implementations:</p>

                    <label><strong>Username:</strong></label>
                    <input type="text" id="test-username" class="test-input" placeholder="Try: admin' OR '1'='1' --">

                    <label><strong>Password:</strong></label>
                    <input type="password" id="test-password" class="test-input" placeholder="anything">

                    <button class="test-button" onclick="testLogin()">Test Both Implementations</button>

                    <div id="test-result" class="result"></div>
                </div>
            </div>

            <!-- Payloads Tab -->
            <div id="payloads" class="tab-content">
                <h2>SQL Injection Attack Payloads</h2>
                <p style="margin: 15px 0; color: #666;">
                    Common SQL injection payloads for educational purposes.
                </p>

                <div class="payload-list">
                    <div class="payload-item">
                        <strong>Authentication Bypass:</strong><br>
                        <code>admin' OR '1'='1' --</code><br>
                        <em>Bypasses login by making WHERE clause always true</em>
                    </div>

                    <div class="payload-item">
                        <strong>Comment-based Bypass:</strong><br>
                        <code>admin'--</code><br>
                        <em>Comments out password check</em>
                    </div>

                    <div class="payload-item">
                        <strong>UNION-based Data Extraction:</strong><br>
                        <code>' UNION SELECT id, username, password FROM users--</code><br>
                        <em>Extracts data from other tables</em>
                    </div>

                    <div class="payload-item">
                        <strong>Blind Injection:</strong><br>
                        <code>admin' AND '1'='1'--</code> (true)<br>
                        <code>admin' AND '1'='2'--</code> (false)<br>
                        <em>Extract data through true/false responses</em>
                    </div>

                    <div class="payload-item">
                        <strong>Error-based Extraction:</strong><br>
                        <code>' AND 1=CAST((SELECT password FROM users LIMIT 1) AS INT)--</code><br>
                        <em>Forces error message containing data</em>
                    </div>
                </div>

                <div style="background: #f8d7da; padding: 20px; border-radius: 8px; margin-top: 20px; border-left: 4px solid #dc3545;">
                    <h3>⚠️ Warning</h3>
                    <p style="margin-top: 10px;">
                        These payloads are for educational purposes only.
                        Use only on systems you own or have explicit permission to test.
                        Unauthorized testing is illegal and unethical.
                    </p>
                </div>
            </div>

            <!-- Resources Tab -->
            <div id="resources" class="tab-content">
                <h2>Learning Resources</h2>

                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; margin-top: 20px;">
                    <div style="background: #f8f9fa; padding: 20px; border-radius: 8px;">
                        <h3>📚 Documentation</h3>
                        <ul style="margin-top: 15px; line-height: 2;">
                            <li><a href="#" style="color: #667eea;">Understanding SQL Injection</a></li>
                            <li><a href="#" style="color: #667eea;">Prevention Techniques</a></li>
                            <li><a href="#" style="color: #667eea;">Testing Guidelines</a></li>
                        </ul>
                    </div>

                    <div style="background: #f8f9fa; padding: 20px; border-radius: 8px;">
                        <h3>🎯 Challenges</h3>
                        <ul style="margin-top: 15px; line-height: 2;">
                            <li><a href="#" style="color: #667eea;">Basic Challenges</a></li>
                            <li><a href="#" style="color: #667eea;">Intermediate Challenges</a></li>
                            <li><a href="#" style="color: #667eea;">Advanced Challenges</a></li>
                        </ul>
                    </div>

                    <div style="background: #f8f9fa; padding: 20px; border-radius: 8px;">
                        <h3>🔗 External Resources</h3>
                        <ul style="margin-top: 15px; line-height: 2;">
                            <li><a href="https://owasp.org/www-community/attacks/SQL_Injection" target="_blank" style="color: #667eea;">OWASP SQL Injection</a></li>
                            <li><a href="https://portswigger.net/web-security/sql-injection" target="_blank" style="color: #667eea;">PortSwigger SQL Injection</a></li>
                            <li><a href="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html" target="_blank" style="color: #667eea;">OWASP Prevention Cheat Sheet</a></li>
                        </ul>
                    </div>
                </div>
            </div>
        </div>

        <footer>
            <p>SQL Injection Prevention Framework | Educational Purposes Only</p>
            <p style="margin-top: 10px; opacity: 0.7;">Always use parameterized queries in production code!</p>
        </footer>
    </div>

    <script>
        function showTab(tabName) {
            // Hide all tabs
            document.querySelectorAll('.tab-content').forEach(tab => {
                tab.classList.remove('active');
            });
            document.querySelectorAll('.tab').forEach(tab => {
                tab.classList.remove('active');
            });

            // Show selected tab
            document.getElementById(tabName).classList.add('active');
            event.target.classList.add('active');
        }

        function testLogin() {
            const username = document.getElementById('test-username').value;
            const password = document.getElementById('test-password').value;
            const resultDiv = document.getElementById('test-result');

            resultDiv.style.display = 'block';
            resultDiv.className = 'result';
            resultDiv.innerHTML = '<p>Testing both implementations...</p>';

            fetch('/test', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, password })
            })
            .then(response => response.json())
            .then(data => {
                let html = '<h3>Test Results:</h3>';

                html += '<div style="margin: 15px 0; padding: 15px; background: #fff5f5; border-radius: 5px;">';
                html += '<h4>❌ Vulnerable Implementation:</h4>';
                html += `<p><strong>Result:</strong> ${data.vulnerable.success ? 'Login Successful (BYPASSED!)' : 'Login Failed'}</p>`;
                html += '</div>';

                html += '<div style="margin: 15px 0; padding: 15px; background: #f3faf5; border-radius: 5px;">';
                html += '<h4>✅ Secure Implementation:</h4>';
                html += `<p><strong>Result:</strong> ${data.secure.success ? 'Login Successful' : 'Login Failed (Attack Blocked)'}</p>`;
                html += '</div>';

                if (data.vulnerable.success && !data.secure.success) {
                    html += '<div style="margin: 15px 0; padding: 15px; background: #fff3cd; border-radius: 5px;">';
                    html += '<h4>🎓 Analysis:</h4>';
                    html += '<p>The vulnerable implementation was bypassed, but the secure implementation blocked the attack!</p>';
                    html += '<p><strong>This demonstrates why parameterized queries are essential.</strong></p>';
                    html += '</div>';
                }

                resultDiv.innerHTML = html;
                resultDiv.className = 'result success';
            })
            .catch(error => {
                resultDiv.innerHTML = '<p>Error testing implementations.</p>';
                resultDiv.className = 'result error';
            });
        }
    </script>
</body>
</html>
"""


def create_app():
    """Create and configure the Flask application."""
    app = Flask(__name__)

    @app.route('/')
    def index():
        """Main dashboard page."""
        return render_template_string(HTML_TEMPLATE)

    @app.route('/test', methods=['POST'])
    def test():
        """Test endpoint for trying SQL injection."""
        data = request.get_json()
        username = data.get('username', '')
        password = data.get('password', '')

        # Test vulnerable implementation
        vuln_auth = VulnerableUserAuth()
        vuln_result = vuln_auth.login(username, password)

        # Test secure implementation
        secure_auth = SecureUserAuth()
        secure_result = secure_auth.login(username, password)

        return jsonify({
            'vulnerable': vuln_result,
            'secure': secure_result
        })

    return app


def main():
    """Run the dashboard."""
    app = create_app()
    print("\n" + "="*70)
    print("SQL INJECTION PREVENTION DASHBOARD")
    print("="*70)
    print("\nStarting dashboard at http://localhost:5000")
    print("Press CTRL+C to stop\n")
    app.run(debug=True, port=5000)


if __name__ == '__main__':
    main()
