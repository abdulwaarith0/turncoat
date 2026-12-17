"""Helpers for external tools."""
import subprocess


def version(tool):
    return subprocess.run([tool, "--version"], capture_output=True, check=False).stdout
