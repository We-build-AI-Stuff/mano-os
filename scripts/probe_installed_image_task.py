"""Exercise the packaged runtime on the disposable disk created by the ISO test."""

import base64
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from ci_tty import native_terminal

from mano_broker.task_factory import control_request

HUMAN = "ci-human"
PASSWORD = Path("/run/mano-ci-login-password")
FILENAME = "installed-image-result.txt"
CONTENT = b"Approved task on the installed image\n"


def command(*arguments, timeout=30, **options):
    return subprocess.run(
        arguments, text=True, capture_output=True, check=True, timeout=timeout, **options,
    )


def human(*arguments, **options):
    return command("/usr/sbin/runuser", "-u", HUMAN, "--", *arguments, **options)


def prompt_client(program, value):
    result = human(
        "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LANG=C.UTF-8",
        "PYTHONPATH=/usr/lib/mano-os", "/usr/bin/python3", "-P", "-c", program,
        input=json.dumps(value),
    )
    return json.loads(result.stdout)


def step(packet):
    return json.loads(
        command("/usr/sbin/mano-core-step", "--mock", input=json.dumps(packet)).stdout
    )["task"]


def main():
    assert sys.platform == "linux" and os.geteuid() == 0
    assert Path("/etc/mano-lab-disposable").read_text().strip() == "mano-phase0-ci"
    assert command("systemd-detect-virt", "--vm").stdout.strip() in {"qemu", "kvm"}
    password = PASSWORD.read_text()
    PASSWORD.unlink()
    assert re.fullmatch(r"[0-9a-f]{40}", password)
    command(
        "/usr/bin/script", "--quiet", "--return",
        "--command", "/usr/sbin/mano-runtime-setup ci-human --start", "/dev/null",
    )
    # Wait for both Type=notify units before making the first effectful request.
    command("/usr/bin/systemctl", "start", "mano-broker.service", "mano-approve.service",
            timeout=60)
    receipt = prompt_client(
        "import json,sys; from mano_prompt.submit import submit_prompt; "
        "print(json.dumps(submit_prompt(json.load(sys.stdin))))",
        "Create one exact file in the installed-image test workspace.",
    )
    assert receipt["state"] == "received" and receipt["task_id"] is None
    prompt_id = receipt["id"]
    program = f"from pathlib import Path; Path({FILENAME!r}).write_bytes({CONTENT!r})"
    packet = dict(
        prompt_id=prompt_id,
        plan=dict(
            capability="terminal.run",
            args=dict(argv=["/usr/bin/python3", "-I", "-c", program],
                      cwd=".", timeout_seconds=10),
            reason="Create the exact installed-image CI artifact",
        ),
    )
    pending = step(packet)
    assert pending["status"] == "awaiting_grant" and pending.get("action_id") is None
    approval_id = pending["approval_id"]
    digest = hashlib.sha256(CONTENT).hexdigest()
    control_request("declare_artifact_contract", dict(
        approval_id=approval_id, path=FILENAME, size=len(CONTENT), sha256=digest,
    ))
    code, output = native_terminal(
        "mano_prompt.approve", (approval_id,), actor=HUMAN,
        answers=((b"Approve this exact operation?", "y"), (b"OS authentication", password)),
    )
    assert code == 0 and b"Approval recorded:" in output and password.encode() not in output
    deadline = time.monotonic() + 45
    while True:
        task = step(packet)
        if task["status"] == "verifying":
            break
        assert task["status"] in {"queued", "running"} and time.monotonic() < deadline
        time.sleep(0.25)
    action_id = task["action_id"]
    artifact = control_request(
        "capture_artifact", dict(action_id=action_id, path=FILENAME),
    )["artifact"]
    verification = control_request("check_artifact_contract", dict(
        action_id=action_id, artifact_id=artifact["artifact_id"],
    ))["verification"]
    assert verification == dict(action_id=action_id, verified=True, predicate="exact-file-v1")
    preview = prompt_client(
        "import json,sys; from mano_prompt.results import read_result; "
        "print(json.dumps(read_result(json.load(sys.stdin))))",
        prompt_id,
    )
    assert preview["prompt"]["task_id"] == task["task_id"]
    result = preview["result"]
    assert result["action_id"] == action_id and result["artifact_id"] == artifact["artifact_id"]
    assert result["path"] == FILENAME and result["sha256"] == digest and not result["truncated"]
    assert base64.b64decode(result["data"], validate=True) == CONTENT
    human("/usr/libexec/mano-stop")
    stopped = prompt_client(
        "import json,sys; from mano_prompt.task_status import read_task_status; "
        "print(json.dumps(read_task_status(json.load(sys.stdin))))",
        prompt_id,
    )
    assert stopped["action_count"] == 1
    assert stopped["actions"] == [
        dict(action_id=action_id, capability="terminal.run", state="done", effect_verified=True),
    ]
    with sqlite3.connect(
        "file:/var/lib/mano-broker/runtime/state.sqlite3?mode=ro", uri=True,
    ) as database:
        grant = database.execute(
            "SELECT g.used,g.revoked FROM grants g JOIN approvals a ON g.id=a.grant_id "
            "WHERE a.id=? AND g.task_id=?",
            (approval_id, task["task_id"]),
        ).fetchone()
        assert grant == (1, 1)
    assert Path("/var/lib/mano-stopd/state").read_bytes().endswith(b":latched\n")
    print(f"MANO_INSTALLED_TASK_OK action={action_id} sha256={digest} stop=latched")


if __name__ == "__main__":
    try:
        main()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        if isinstance(error.stderr, str) and error.stderr:
            print(error.stderr[-4096:], file=sys.stderr, flush=True)
        subprocess.run(
            ["/usr/bin/journalctl", "-b", "--no-pager", "-n", "25", "-u", "mano-broker.service",
             "-u", "mano-approve.service", "-u", "mano-stopd.service"],
            check=False, timeout=8,
        )
        raise
