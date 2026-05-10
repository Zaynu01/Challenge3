#!/usr/bin/env python3
"""
vulnerable_app.py - A simple ping utility web application
Intentionally vulnerable to CWE-78: OS Command Injection
For educational purposes only - Part of CVE-2017-5123 challenge
"""

from flask import Flask, request, render_template_string

app = Flask(__name__)

# HTML template for the web interface
HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Network Ping Utility</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 600px; margin: 50px auto; }
        input { width: 300px; padding: 8px; }
        button { padding: 8px 20px; background: #007bff; color: white; border: none; cursor: pointer; }
        pre { background: #f4f4f4; padding: 15px; border-radius: 5px; }
    </style>
</head>
<body>
    <h2>Network Ping Utility</h2>
    <p>Enter an IP address or hostname to ping:</p>
    <form method="POST">
        <input type="text" name="host" placeholder="e.g. google.com" value="{{ host }}">
        <button type="submit">Ping</button>
    </form>
    {% if output %}
    <h3>Result:</h3>
    <pre>{{ output }}</pre>
    {% endif %}
</body>
</html>
"""

@app.route("/", methods=["GET", "POST"])
def ping():
    output = ""
    host = ""

    if request.method == "POST":
        host = request.form.get("host", "")

        # ====================================================
        # VULNERABLE LINE - CWE-78: OS Command Injection
        # User input is passed directly to os.system() without
        # any sanitization or validation. An attacker can inject
        # additional commands using shell metacharacters like:
        # ; | && || `cmd`
        # Example: "google.com; cat /etc/passwd"
        # This will execute BOTH ping AND cat /etc/passwd
        # ====================================================
        import os
        output = os.popen("ping -c 2 " + host).read()  # VULNERABLE LINE

    return render_template_string(HTML, output=output, host=host)

if __name__ == "__main__":
    # Run on all interfaces so it's accessible remotely
    app.run(host="0.0.0.0", port=5000, debug=True)
