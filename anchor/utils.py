import subprocess
import shutil

def read_file(path: str) -> str | None:
    try:
        with open(path, "r") as f:
            return f.read()
    except (FileNotFoundError, PermissionError, IsADirectoryError):
        return None


def run(cmd: list[str], timeout: int = 5) -> tuple[int, str, str]:
    if shutil.which(cmd[0]) is None:
        return -1, "", f"binary not found: {cmd[0]}"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -2, "", "command timed out"
    except Exception as e:
        return -3, "", str(e)


def binary_exists(name: str) -> bool:
    return shutil.which(name) is not None


def file_permissions_octal(path: str) -> str | None:
    import os
    try:
        mode = os.stat(path).st_mode
        return oct(mode & 0o777)[2:].zfill(3)
    except (FileNotFoundError, PermissionError):
        return None
