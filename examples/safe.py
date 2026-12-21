"""Exemplo seguro correspondente, para comparação."""

import html
import json
import os
import shlex
import subprocess
from pathlib import Path

import yaml
from flask import Response, request
from markupsafe import Markup


def safe(cursor):
    user_id = int(request.args.get("id", "0"))
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))

    name = html.escape(request.form["name"])
    greeting = Markup("<h1>Olá " + name + "</h1>")
    response = Response(html.escape(request.headers.get("X-Name", "")))

    base_dir = Path("uploads").resolve()
    filename = os.path.basename(request.cookies.get("file", ""))
    target = (base_dir / filename).resolve()
    if base_dir not in target.parents and target != base_dir:
        raise ValueError("caminho fora do diretório permitido")
    with open(target, encoding="utf-8") as handle:
        content = handle.read()

    # Sem shell: cada argumento é separado.
    subprocess.run(["printf", "%s", request.form["name"]], check=False)
    quoted = shlex.quote(request.form["name"])
    subprocess.run("printf %s " + quoted, shell=True, check=False)

    payload = request.get_json()
    restored = json.loads(json.dumps(payload))
    config = yaml.safe_load(request.data)

    return greeting, response, content, restored, config
