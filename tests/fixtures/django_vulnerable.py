"""Realistic Django views with deliberate vulnerabilities."""

import pickle

import requests
from django.db import connection
from django.http import HttpResponse, JsonResponse
from django.utils.safestring import mark_safe


def user_search(req):
    term = req.GET.get("q", "")
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT * FROM users WHERE name = '{term}'")
    return HttpResponse(mark_safe(f"<p>{term}</p>"))


def import_profile(request):
    payload = request.body
    profile = pickle.loads(payload)
    return JsonResponse({"ok": True})


def fetch_remote(request):
    target = request.POST["target"]
    response = requests.get(target, timeout=5)
    return JsonResponse({"body": response.text})
