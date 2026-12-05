"""Controlled fixture for static scanning only."""
import requests


def fetch_document(url):
    return requests.get(url, verify=False, timeout=10)
