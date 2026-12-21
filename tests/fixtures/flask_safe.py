"""The same Flask features written with parameterisation and allowlists."""

import subprocess
from pathlib import Path
from urllib.parse import urlparse

import requests
from flask import Flask, request
from markupsafe import Markup, escape

app = Flask(__name__)
ALLOWED_HOSTS = {"example.com"}
UPLOAD_DIR = Path("/srv/uploads")


@app.route("/users/<name>")
def user_detail(name, cursor):
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))
    return Markup(f"<h1>{escape(name)}</h1>")


@app.route("/search")
def search(cursor):
    term = request.args.get("q", "")
    cursor.execute(
        "SELECT * FROM docs WHERE title LIKE ?",
        (f"%{term}%",),
    )
    return "ok"


@app.route("/preview")
def preview():
    url = request.args["url"]
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        return "blocked", 400
    return requests.get(url, timeout=5).text


@app.route("/convert", methods=["POST"])
def convert():
    filename = Path(request.form["filename"]).name
    subprocess.run(["convert", filename, "out.png"], check=False)
    return "done"
