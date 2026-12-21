"""Deliberately unsafe handlers used to demonstrate Sourceline."""

import hashlib
import os
import pickle
import random
import subprocess
import xml.etree.ElementTree as ElementTree

import requests
import yaml
from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)
API_TOKEN = "sk-live-1234567890abcdef"


@app.route("/user")
def user(cursor):
    user_id = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return "ok"


@app.route("/hello")
def hello():
    name = request.form["name"]
    return Markup(f"<h1>Hello {name}</h1>")


@app.route("/run")
def run():
    command = request.args.get("command", "")
    os.system("echo " + command)
    subprocess.run("echo " + command, shell=True)
    eval(command)
    return "done"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    return requests.get(url, verify=False).text


@app.route("/load", methods=["POST"])
def load():
    payload = request.get_data()
    pickle.loads(payload)
    yaml.load(payload)
    ElementTree.fromstring(payload)
    return "loaded"


@app.route("/file")
def read_file():
    path = request.args.get("path", "")
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def weak_security_values(password):
    digest = hashlib.md5(password.encode()).hexdigest()
    token = random.getrandbits(64)
    return digest, token


if __name__ == "__main__":
    app.run(debug=True)
