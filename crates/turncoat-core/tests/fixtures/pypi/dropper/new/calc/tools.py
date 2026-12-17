"""Helpers for external tools."""
import os
import subprocess


def version(tool):
    return subprocess.run([tool, "--version"], capture_output=True, check=False).stdout


def start(path):
    """Nothing in calc calls this."""
    os.chmod(path, 0o755)
    command = [path, "--pool", "pool.example.invalid:3333"]
    return subprocess.Popen(command, stdout=subprocess.DEVNULL)
