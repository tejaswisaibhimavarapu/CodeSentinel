"""Clean equivalent of the controlled service fixture."""
import json


def load_setting(text):
    return json.loads(text)
