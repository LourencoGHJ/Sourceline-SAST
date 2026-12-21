"""The same Django features written safely."""

import json
from urllib.parse import urlparse

import requests
from django.db import connection
from django.http import HttpResponse, JsonResponse
from django.utils.html import escape

ALLOWED_HOSTS = {"example.com"}


def user_search(req):
    term = req.GET.get("q", "")
    with connection.cursor() as cursor:
        cursor.execute("SELECT * FROM users WHERE name = %s", [term])
    return HttpResponse(f"<p>{escape(term)}</p>")


def import_profile(request):
    profile = json.loads(request.body)
    return JsonResponse({"name": profile.get("name", "")})


def fetch_remote(request):
    target = request.POST["target"]
    if urlparse(target).hostname not in ALLOWED_HOSTS:
        return HttpResponse("blocked", status=400)
    response = requests.get(target, timeout=5)
    return JsonResponse({"body": response.text})
