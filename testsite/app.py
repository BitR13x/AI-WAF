"""Minimal test web application for AI-WAF live testing."""

from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/")
def index():
    return """<!DOCTYPE html>
<html>
<head><title>AI-WAF Test Site</title></head>
<body>
  <h1>AI-WAF Test Site</h1>
  <p>This site is protected by AI-WAF. Use it to verify attack detection.</p>
  <ul>
    <li><a href="/search?q=hello">Normal search</a></li>
    <li><a href="/user/1">User profile</a></li>
    <li><a href="/api/data">API endpoint</a></li>
  </ul>
</body>
</html>"""

# vulnerable
@app.route("/search")
def search():
    q = request.args.get("q", "")
    return f"<h2>Search results for: {q!r}</h2><p>No results found.</p>"

@app.route("/user/<int:user_id>")
def user(user_id):
    return jsonify({"id": user_id, "name": f"User {user_id}", "role": "viewer"})

@app.route("/api/data")
def api_data():
    return jsonify({"status": "ok", "records": [1, 2, 3]})

@app.route("/api/submit", methods=["POST"])
def submit():
    data = request.get_json(silent=True) or {}
    return jsonify({"received": data, "status": "ok"})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
