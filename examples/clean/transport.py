"""Clean equivalent of the controlled transport fixture."""
import requests


def fetch_document(url):
    return requests.get(url, verify=True, timeout=10)
