"""The same ideas written with parameterisation and allowlists."""

import hashlib
import os
import secrets
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml
from defusedxml import ElementTree
from flask import Flask, request
from markupsafe import Markup, escape

app = Flask(__name__)
API_TOKEN = os.environ["API_TOKEN"]
BASE_DIR = Path("/srv/files").resolve()
ALLOWED_HOSTS = {"example.com"}


@app.route("/user")
def user(cursor):
    user_id = int(request.args.get("id", "0"))
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return "ok"


@app.route("/hello")
def hello():
    name = escape(request.form["name"])
    return Markup(f"<h1>Hello {name}</h1>")


@app.route("/run")
def run():
    name = request.args.get("name", "")
    subprocess.run(["echo", name], check=False)
    return "done"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        return "blocked", 400
    # The host check above is application logic; Sourceline still sees a
    # user-controlled URL, so this known-safe call is suppressed explicitly.
    return requests.get(url, timeout=5).text  # sourceline: ignore[SL-SSRF-001]


@app.route("/load", methods=["POST"])
def load():
    payload = request.get_data()
    yaml.safe_load(payload)
    ElementTree.fromstring(payload)
    return "loaded"


@app.route("/file")
def read_file():
    requested = Path(request.args.get("path", "")).name
    path = (BASE_DIR / requested).resolve()
    if BASE_DIR not in path.parents:
        return "blocked", 400
    with open(path, encoding="utf-8") as handle:  # sourceline: ignore[SL-PATH-001]
        return handle.read()


def strong_security_values(password):
    digest = hashlib.sha256(password.encode()).hexdigest()
    token = secrets.token_hex(32)
    return digest, token


if __name__ == "__main__":
    app.run(debug=False)
