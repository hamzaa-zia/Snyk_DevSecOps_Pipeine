"""INTENTIONAL TEST-ONLY VULNERABILITY: never deploy or expose this app."""

import sqlite3

from flask import Flask, jsonify, request


app = Flask(__name__)


@app.get("/search")
def search():
    name = request.args.get("name", "")
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE users (name TEXT)")
    query = "SELECT name FROM users WHERE name = '" + name + "'"
    results = connection.execute(query).fetchall()
    connection.close()
    return jsonify(results=[row[0] for row in results])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
