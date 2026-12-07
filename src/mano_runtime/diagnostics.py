"""Read-only hardware and capacity diagnostics for the installed runtime."""

import argparse
import json
import os
import platform
import shutil
from pathlib import Path


def collect():
    memory = {}
    wanted = {"MemTotal": "total", "MemAvailable": "available", "SwapTotal": "swap_total"}
    for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
        name, _, value = line.partition(":")
        if name in wanted:
            amount, unit = value.split()
            if unit != "kB":
                raise ValueError(f"Unexpected memory unit for {name}")
            memory[wanted[name]] = int(amount)
    if set(memory) != set(wanted.values()):
        raise ValueError("The kernel did not report total, available, and swap memory")
    root = shutil.disk_usage("/")
    return {
        "architecture": platform.machine(),
        "cpu_threads_available": len(os.sched_getaffinity(0)),
        "memory_kib": memory,
        "root_storage_bytes": {"total": root.total, "available": root.free},
        "firmware": "UEFI" if Path("/sys/firmware/efi").is_dir() else "EFI unavailable",
        "graphics_render_nodes": sum(
            path.is_char_device() for path in Path("/dev/dri").glob("renderD*")
        ),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable diagnostics")
    args = parser.parse_args(argv)
    if platform.system() != "Linux":
        parser.error("hardware diagnostics require Linux")
    try:
        report = collect()
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not read hardware diagnostics: {error}\n")
    if args.json:
        print(json.dumps(report, sort_keys=True))
        return
    memory = report["memory_kib"]
    root = report["root_storage_bytes"]
    print(
        f"Architecture {report['architecture']}, "
        f"{report['cpu_threads_available']} available CPU threads"
    )
    print(
        f"Memory {memory['available'] / 1024**2:.2f} of "
        f"{memory['total'] / 1024**2:.2f} GiB available"
    )
    print(f"Swap {memory['swap_total'] / 1024**2:.2f} GiB configured")
    print(
        f"Root storage {root['available'] / 1024**3:.2f} of "
        f"{root['total'] / 1024**3:.2f} GiB available"
    )
    print(f"Firmware {report['firmware']}")
    print(f"Graphics render devices {report['graphics_render_nodes']}")


if __name__ == "__main__":
    main()
