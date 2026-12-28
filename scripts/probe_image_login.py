"""Authenticate a disposable installed VM through its own console greeter."""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path


def qmp(monitor, execute, arguments=None):
    command = {"execute": execute}
    if arguments is not None:
        command["arguments"] = arguments
    monitor.write((json.dumps(command) + "\n").encode())
    monitor.flush()
    while line := monitor.readline():
        response = json.loads(line)
        if "error" in response:
            raise RuntimeError(f"QEMU monitor rejected {execute}")
        if "return" in response:
            return
    raise RuntimeError("QEMU monitor disconnected during login")


def type_line(monitor, value):
    for character in value:
        key = "minus" if character == "-" else character
        qmp(monitor, "human-monitor-command", {"command-line": f"sendkey {key}"})
        time.sleep(0.15)
    qmp(monitor, "human-monitor-command", {"command-line": "sendkey ret"})


def wait_for_greeter(guest, serial):
    deadline = time.monotonic() + 180
    while guest.poll() is None and time.monotonic() < deadline:
        if serial.exists() and b"MANO_GREETER_READY" in serial.read_bytes():
            return
        time.sleep(1)
    raise RuntimeError("The installed greeter did not become ready")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("qemu", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if sys.platform != "linux" or os.environ.get("GITHUB_ACTIONS") != "true":
        parser.error("the login probe requires a disposable Linux CI runner")
    password = os.environ.pop("MANO_CI_LOGIN_PASSWORD", "")
    if len(password) != 40 or any(character not in "0123456789abcdef" for character in password):
        parser.error("a disposable hex login password is required")
    monitor_path = args.scratch / "login.qmp"
    serial = args.report / "installed-serial.log"
    command = [*args.qemu, "-vga", "virtio", "-qmp", f"unix:{monitor_path},server=on,wait=off"]
    with (args.report / "installed-qemu.log").open("wb") as log:
        with subprocess.Popen(command, stdout=log, stderr=log) as guest:
            try:
                wait_for_greeter(guest, serial)
                with socket.socket(socket.AF_UNIX) as connection:
                    connection.settimeout(3)
                    connection.connect(str(monitor_path))
                    with connection.makefile("rwb") as monitor:
                        if "QMP" not in json.loads(monitor.readline()):
                            raise RuntimeError("QEMU did not send the login monitor greeting")
                        qmp(monitor, "qmp_capabilities")
                        type_line(monitor, "ci-human")
                        time.sleep(2)
                        type_line(monitor, password)
                task_probe = os.environ.get("MANO_CI_VERIFY_INSTALL_TASK") == "true"
                if guest.wait(timeout=180 if task_probe else 120) != 0:
                    raise RuntimeError("The installed guest exited unsuccessfully")
            finally:
                if guest.poll() is None:
                    guest.kill()


if __name__ == "__main__":
    main()
