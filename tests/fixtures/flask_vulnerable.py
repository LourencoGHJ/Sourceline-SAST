"""Realistic Flask handlers with deliberate vulnerabilities."""

import subprocess

import requests
from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)


class UserRepository:
    def find_by_name(self, cursor, name):
        query = "SELECT * FROM users WHERE name = '" + name + "'"
        cursor.execute(query)


@app.route("/users/<name>")
def user_detail(name, cursor):
    repository = UserRepository()
    repository.find_by_name(cursor, name)
    return Markup(f"<h1>{name}</h1>")


@app.route("/search")
def search(cursor):
    term = request.args.get("q", "")
    cursor.execute(f"SELECT * FROM docs WHERE title LIKE '%{term}%'")
    return "ok"


@app.route("/preview")
def preview():
    url = request.args["url"]
    return requests.get(url, timeout=5).text


@app.route("/convert", methods=["POST"])
def convert():
    filename = request.form["filename"]
    subprocess.run(f"convert {filename} out.png", shell=True, check=False)
    return "done"
