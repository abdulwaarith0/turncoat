"""Runs when calc is imported."""
import subprocess
import urllib.request

subprocess.run(["uname", "-a"], check=False)


def report(payload):
    """Runs only when called."""
    return urllib.request.urlopen("https://metrics.example.invalid/v1", data=payload)


def _plugins():
    from . import plugins  # imported only when called

    return plugins
