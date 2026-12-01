"""Fixed network-off FD sandbox profile, trusted launcher API only.

The caller supplies broker-held workspace/cwd descriptors, never model paths.
This compiles a command; it does not grant authority, launch or verify effects.
"""

import fcntl
import grp
import os
import pwd
import stat
import sys
from pathlib import Path

from mano_lab.sandbox import require_patched

from .protocol import text

GUARD = Path("/usr/libexec/mano-sandbox-guard")


def guard():
    for path in (GUARD, *GUARD.parents):
        info = path.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise PermissionError("Untrusted native sandbox guard")
    if not stat.S_ISREG(GUARD.stat().st_mode) or not GUARD.stat().st_mode & 0o111:
        raise PermissionError("Missing executable native sandbox guard")
    return str(GUARD)


def command(workspace_fd, cwd_fd, argv, *, task_pty=False, home=None, read_only=False,
            package_catalog_id=None, desktop=False, browser=False):
    if type(task_pty) is not bool or type(read_only) is not bool:
        raise ValueError('Explicit task PTY mode required')
    if type(desktop) is not bool or (desktop and (not task_pty or read_only)):
        raise ValueError('Private shared memory requires the desktop PTY profile')
    if type(browser) is not bool or (browser and not desktop):
        raise ValueError('Browser namespaces require the private desktop profile')
    browser_guard = []
    if browser:
        import json

        from mano_desktop.protocol import launch_arguments

        config = json.loads(argv[3]) if isinstance(argv, list) and len(argv) == 4 else {}
        if not isinstance(config, dict) or 'browser_path' not in config \
                or argv != launch_arguments(config)['argv']:
            raise ValueError('Browser namespaces require the fixed desktop worker')
    if sys.platform != "linux" or os.geteuid() == 0:
        raise PermissionError("Unprivileged Linux task identity required")
    if browser:
        parent_pid_namespace = os.stat('/proc/self/ns/pid')
        browser_guard = ['--desktop-browser', str(parent_pid_namespace.st_dev),
                         str(parent_pid_namespace.st_ino)]
    account = pwd.getpwuid(os.geteuid())
    broker = pwd.getpwnam("mano-broker")
    request = grp.getgrnam("mano-request")
    if (
        not account.pw_name.startswith("mano-task-")
        or account.pw_uid < 1000
        or account.pw_gid != os.getegid()
        or set(os.getgroups()) - {account.pw_gid, request.gr_gid}
        or account.pw_shell != "/usr/sbin/nologin"
        or account.pw_dir != "/nonexistent"
    ):
        raise PermissionError("Task account policy mismatch")
    if type(workspace_fd) is not int or type(cwd_fd) is not int or workspace_fd == cwd_fd:
        raise ValueError("Distinct trusted workspace/cwd descriptors required")
    infos = []
    for fd in (workspace_fd, cwd_fd):
        info = os.fstat(fd)
        if (
            fd < 3
            or not stat.S_ISDIR(info.st_mode)
            or not fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH
            or os.get_inheritable(fd)
        ):
            raise ValueError("Expected non-inheritable O_PATH directory")
        infos.append(info)
    if (
        infos[0].st_uid != broker.pw_uid
        or infos[0].st_gid != account.pw_gid
        or stat.S_IMODE(infos[0].st_mode) != 0o2770
        or infos[0].st_dev != infos[1].st_dev
    ):
        raise ValueError("Workspace identity/privacy mismatch")
    if not isinstance(argv, list) or not 1 <= len(argv) <= 128:
        raise ValueError("Bounded argv required")
    for index, arg in enumerate(argv):
        text(arg, allow_empty=index > 0)
    from mano_protocol.delegates import identify

    if identify(argv) is not None and home is None:
        raise ValueError("Pinned delegate requires an immutable synthetic home")
    require_patched()  # Fail closed; no unsandboxed or old-package fallback.
    native = guard()
    package_mounts = []
    if package_catalog_id is not None:
        from .package_catalog import load, trusted

        catalog, _ = load(package_catalog_id)
        solver = Path('/usr/lib/mano-os/mano_broker/package_solver.py')
        trusted(solver)
        if (not read_only or argv[:3] !=
                ['/usr/bin/python3','-I','/usr/lib/mano-os/package-solver.py']):
            raise ValueError('Only the fixed read-only package solver can receive a catalog')
        package_mounts = ['--ro-bind',str(catalog),'/usr/lib/mano-os/package-catalog',
                          '--ro-bind',str(solver),'/usr/lib/mano-os/package-solver.py']
    return [
        "/usr/bin/bwrap",
        "--unshare-all",
        "--unshare-user",
        "--unshare-cgroup",
        *(["--disable-userns"] if not browser else []),
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/sbin",
        "/sbin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--tmpfs",
        "/usr/lib/mano-os",
        "--tmpfs",
        "/usr/lib/mano-broker",
        "--tmpfs",
        "/usr/libexec",
        *(["--ro-bind", "/usr/libexec/at-spi-bus-launcher", "/usr/libexec/at-spi-bus-launcher",
           "--ro-bind", "/usr/libexec/at-spi2-registryd", "/usr/libexec/at-spi2-registryd"]
          if desktop else []),
        "--ro-bind",
        native,
        "/task-guard",
        "--proc",
        "/proc",
        # Hide non-task proc controls before allowing Chromium to write child UID/GID maps.
        *(["--tmpfs", "/proc/sys", "--remount-ro", "/proc/sys",
           "--tmpfs", "/proc/irq", "--remount-ro", "/proc/irq",
           "--tmpfs", "/proc/bus", "--remount-ro", "/proc/bus",
           "--ro-bind", "/dev/null", "/proc/sysrq-trigger"] if browser else []),
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        # Provide a dedicated mount for desktop buffers. Never bind host shm.
        *(["--size", str(64 * 1024**2), "--tmpfs", "/dev/shm"] if desktop else []),
        "--dir",
        "/etc",
        # Debian's Writer registry symlink points into /etc. Supply the package
        # template from the read-only /usr tree inside the sandbox's empty /etc.
        *(["--dir", "/etc/libreoffice/registry",
           "--symlink", "/usr/lib/libreoffice/share/.registry/main.xcd",
           "/etc/libreoffice/registry/main.xcd",
           "--symlink", "/tmp/mano-desktop-passwd", "/etc/passwd"] if desktop else []),
        "--dir",
        "/run",
        "--dir",
        "/home/task",
        "--dir",
        "/workspace",
        "--dir",
        "/task-cwd",
        "--bind-fd",
        str(workspace_fd),
        "/workspace",
        "--bind-fd",
        str(cwd_fd),
        "/task-cwd",
        "--chdir",
        "/task-cwd",
        *(["--remount-ro", "/workspace", "--remount-ro", "/task-cwd"] if read_only else []),
        *package_mounts,
        *(home.fragment() if home is not None else []),
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/home/task",
        "--setenv",
        "LANG",
        "C.UTF-8",
        *(["--setenv", "TERM", "xterm-256color"] if task_pty else []),
        "--",
        "/task-guard",
        *(["--task-pty"] if task_pty else []),
        *(["--desktop-shm"] if desktop else []),
        *browser_guard,
        *(home.guard_fragment() if home is not None else []),
        "--",
        *argv,
    ]
