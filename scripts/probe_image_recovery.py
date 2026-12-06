"""Boot the actual development ISO through its BIOS recovery menu entry."""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RECOVERY_ARGUMENTS = {
    "boot=live",
    "nopersistence",
    "systemd.unit=multi-user.target",
    "systemd.mask=mano-runtime.target",
}


def serial_text(path):
    return path.read_text(errors="replace") if path.exists() else ""


def qmp(stream, execute, arguments=None):
    request = {"execute": execute}
    if arguments is not None:
        request["arguments"] = arguments
    stream.write((json.dumps(request) + "\n").encode())
    stream.flush()
    while line := stream.readline():
        reply = json.loads(line)
        if "error" in reply:
            raise RuntimeError(reply["error"])
        if "return" in reply:
            return
    raise RuntimeError("QEMU closed the monitor connection")


def select_recovery(guest, monitor, serial):
    deadline = time.monotonic() + 15
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(2)
        while not monitor.exists():
            if guest.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("QEMU did not open the recovery boot monitor")
            time.sleep(0.1)
        connection.connect(str(monitor))
        with connection.makefile("rwb") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise RuntimeError("QEMU did not send a monitor greeting")
            qmp(stream, "qmp_capabilities")
            while time.monotonic() < deadline and guest.poll() is None:
                if "Kernel command line:" in serial_text(serial):
                    return
                qmp(stream, "human-monitor-command", {"command-line": "sendkey r"})
                time.sleep(0.35)


def verify_recovery(guest, serial):
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline and guest.poll() is None:
        output = serial_text(serial)
        lines = output.splitlines()
        for line in lines:
            if "Kernel command line:" in line:
                args = line.split("Kernel command line:", 1)[1].split()
                if not RECOVERY_ARGUMENTS.issubset(args):
                    raise RuntimeError("The BIOS menu booted without the recovery arguments")
                reached_text_target = any(
                    "Reached target" in message and "multi-user.target" in message
                    for message in lines
                )
                if reached_text_target and "mano login:" in output:
                    return
                break
        time.sleep(1)
    raise RuntimeError("Recovery did not reach the text login before the deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    if sys.platform != "linux" or os.environ.get("GITHUB_ACTIONS") != "true":
        parser.error("the recovery probe requires a disposable Linux CI runner")
    serial = args.report / "recovery-serial.log"
    with tempfile.TemporaryDirectory(prefix="mr-", dir=os.environ["RUNNER_TEMP"]) as scratch:
        monitor = Path(scratch) / "qmp"
        argv = [
            "qemu-system-x86_64", "-m", "3072", "-smp", "2", "-display", "none",
            "-nic", "none", "-no-reboot", "-boot", "order=d", "-cdrom", str(args.iso),
            "-qmp", f"unix:{monitor},server=on,wait=off", "-serial", f"file:{serial}",
        ]
        with (args.report / "recovery-qemu.log").open("wb") as log:
            with subprocess.Popen(argv, stdout=log, stderr=log) as guest:
                try:
                    select_recovery(guest, monitor, serial)
                    verify_recovery(guest, serial)
                finally:
                    if guest.poll() is None:
                        guest.kill()
    (args.report / "recovery-boot-result.txt").write_text(
        "The BIOS recovery menu entry booted to the live text login.\n"
    )


if __name__ == "__main__":
    main()
