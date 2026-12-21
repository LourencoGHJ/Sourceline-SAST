"""Exemplo deliberadamente vulnerável para demonstração do analisador.

Não execute este ficheiro em produção. Ele existe apenas para o SAST
encontrar fluxos fonte -> sink.
"""

import os
import pickle
import subprocess
import sys

import yaml
from flask import Response, request
from markupsafe import Markup


def vulnerable(cursor):
    user_id = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)

    name = request.form["name"]
    greeting = Markup("<h1>Olá " + name + "</h1>")
    response = Response(request.headers.get("X-Name", ""))

    filename = request.cookies.get("file", "")
    with open(filename, encoding="utf-8") as handle:
        content = handle.read()

    command = "cat " + filename
    os.system(command)
    subprocess.run("echo " + name, shell=True)

    expression = input("Expressão: ")
    result = eval(expression)
    exec(expression)

    payload = request.get_json()
    restored = pickle.loads(payload)
    config = yaml.load(request.data)

    token = os.environ["TOKEN"]
    argument = sys.argv[1]
    cursor.raw("SELECT '" + token + argument + "'")

    return greeting, response, content, result, restored, config
