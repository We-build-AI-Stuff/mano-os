"""Boot the actual development ISO through its BIOS and UEFI recovery menus."""

import argparse
import json
import os
import shutil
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
OVMF = Path("/usr/share/OVMF")


def serial_text(path):
    return path.read_bytes().decode("utf-8", errors="replace") if path.exists() else ""


def kernel_arguments(output):
    prefix = "Kernel command line:"
    for line in output.split("\n")[:-1]:
        if prefix in line:
            return line.split(prefix, 1)[1].split()
    return None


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


def select_recovery(guest, monitor, serial, menu_wait):
    deadline = time.monotonic() + menu_wait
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
                if kernel_arguments(serial_text(serial)) is not None:
                    return
                qmp(stream, "human-monitor-command", {"command-line": "sendkey r"})
                time.sleep(0.35)


def verify_recovery(guest, serial, firmware):
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline and guest.poll() is None:
        output = serial_text(serial)
        args = kernel_arguments(output)
        if args is not None:
            if not RECOVERY_ARGUMENTS.issubset(args):
                raise RuntimeError(f"The {firmware} menu booted without the recovery arguments")
            reached_text_target = any(
                "Reached target" in message and "multi-user.target" in message
                for message in output.splitlines()
            )
            if reached_text_target and "mano login:" in output:
                if firmware == "UEFI" and "efi: EFI v" not in output:
                    raise RuntimeError("The recovery guest did not report UEFI firmware")
                return
        time.sleep(1)
    raise RuntimeError("Recovery did not reach the text login before the deadline")


def boot_recovery(iso, report, scratch, firmware, firmware_args, menu_wait):
    name = f"recovery-{firmware.lower()}"
    serial = report / f"{name}-serial.log"
    monitor = scratch / f"{firmware.lower()}.qmp"
    argv = [
        "qemu-system-x86_64", "-m", "3072", "-smp", "2", "-display", "none",
        "-nic", "none", "-no-reboot", "-boot", "order=d", "-cdrom", str(iso),
        "-qmp", f"unix:{monitor},server=on,wait=off", "-serial", f"file:{serial}",
        *firmware_args,
    ]
    with (report / f"{name}-qemu.log").open("wb") as log:
        with subprocess.Popen(argv, stdout=log, stderr=log) as guest:
            try:
                select_recovery(guest, monitor, serial, menu_wait)
                verify_recovery(guest, serial, firmware)
            finally:
                if guest.poll() is None:
                    guest.kill()
    with (report / "recovery-boot-result.txt").open("a", encoding="ascii") as result:
        result.write(f"The {firmware} recovery menu entry booted to the live text login.\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    if sys.platform != "linux" or os.environ.get("GITHUB_ACTIONS") != "true":
        parser.error("the recovery probe requires a disposable Linux CI runner")
    (args.report / "recovery-boot-result.txt").write_text("", encoding="ascii")
    with tempfile.TemporaryDirectory(prefix="mr-", dir=os.environ["RUNNER_TEMP"]) as directory:
        scratch = Path(directory)
        boot_recovery(args.iso, args.report, scratch, "BIOS", (), 15)
        variables = scratch / "OVMF_VARS_4M.fd"
        shutil.copyfile(OVMF / variables.name, variables)
        firmware = (
            "-machine", "q35",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={OVMF / 'OVMF_CODE_4M.fd'}",
            "-drive", f"if=pflash,format=raw,unit=1,file={variables}",
        )
        boot_recovery(args.iso, args.report, scratch, "UEFI", firmware, 45)


if __name__ == "__main__":
    main()
