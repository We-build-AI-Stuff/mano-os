"""Drive the unmodified installed prompt through AT-SPI on the fresh Debian VM."""

import argparse
import hashlib
import json
import re
import subprocess
import time
from pathlib import Path

import dbus

ROOT = Path("/run/mano-stock-human")


def wait(check, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError("Unmodified stock prompt stage timed out")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--duration", type=int, choices=(120, 900), default=120)
    args = parser.parse_args()
    status = dbus.SessionBus().get_object("org.a11y.Bus", "/org/a11y/bus")
    dbus.Interface(status, "org.freedesktop.DBus.Properties").Set(
        "org.a11y.Status", "IsEnabled", dbus.Boolean(True)
    )
    import pyatspi

    def nodes(node, depth=0):
        if depth > 12:
            return
        yield node
        for index in range(min(node.childCount, 200)):
            yield from nodes(node.getChildAtIndex(index), depth + 1)

    def tree():
        return list(nodes(pyatspi.Registry.getDesktop(0)))

    def text():
        return "\n".join(str(node.name) for node in tree())

    def control(name, roles):
        def find():
            matches = [
                node
                for node in tree()
                if node.name == name
                and node.getRoleName() in roles
                and node.getState().contains(pyatspi.STATE_SENSITIVE)
            ]
            return matches[0] if len(matches) == 1 else None

        return wait(find)

    def click(name, roles=frozenset({"button", "push button"})):
        action = control(name, roles).queryAction()
        assert action.nActions and action.doAction(0), name

    def editable():
        for node in tree():
            if node.getRoleName() in {"text", "entry", "text entry"}:
                try:
                    return node, node.queryEditableText()
                except NotImplementedError:
                    pass
        return None

    def identity(label):
        match = re.search(r"^" + label + r": ([0-9a-f]{32})$", text(), re.MULTILINE)
        return match.group(1) if match else None

    def focused_window(title):
        compositor = json.loads(
            subprocess.check_output(["swaymsg", "-r", "-t", "get_tree"], text=True, timeout=5)
        )

        def walk(node):
            yield node
            for child in node.get("nodes", []) + node.get("floating_nodes", []):
                yield from walk(child)

        windows = [node for node in walk(compositor)
                   if node.get('name') == title and node.get('visible') and node.get('focused')]
        return windows[0]['id'] if len(windows) == 1 else None

    def capture(name, title="Task permissions"):
        wait(lambda: focused_window(title))
        # Accessibility text can precede the compositor's final paint. Require settled
        # pixels, rather than accepting one transitional damage/animation frame.
        time.sleep(1)
        previous = None
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            subprocess.run(["grim", str(ROOT / name)], check=True, capture_output=True, timeout=10)
            digest = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            if digest == previous:
                return
            previous = digest
            time.sleep(0.35)
        raise AssertionError("Stock GUI capture did not settle to consecutive identical frames")

    assert wait(editable)[1].setTextContents("Clean Debian runtime reboot witness")
    click("Send")
    prompt_id = wait(lambda: identity("Request"))
    (ROOT / "received.json").write_text(json.dumps(dict(prompt_id=prompt_id)) + "\n")
    wait(lambda: (ROOT / "provisioned").exists(), 40)
    # No injected app observer or manual refresh: use the packaged status timer.
    task_id = wait(lambda: identity("Task"))
    click("Permissions")
    wait(lambda: "New automatic grants: unavailable" in text())
    click("Auto", {"radio button", "check box"})
    for label, value in (
        ("Duration (seconds)", args.duration),
        ("Automatic grants", 3),
        ("Action timeout (seconds)", 10),
    ):
        control(label, {"spin button", "spinbutton"}).queryValue().currentValue = value
    click("Request profile approval")
    approval_id = wait(lambda: identity("Approval"))
    pending = text()
    assert "Pending terminal review at acknowledgement" in pending
    assert "New automatic grants: unavailable" in pending
    assert not any(node.getRoleName() in {"password text", "password entry"} for node in tree())
    capture("stock-permissions-pending.png")
    (ROOT / "pending.json").write_text(
        json.dumps(dict(prompt_id=prompt_id, task_id=task_id, approval_id=approval_id)) + "\n"
    )
    wait(lambda: (ROOT / "approved").exists(), 40)
    click("Refresh permissions")
    wait(lambda: "New automatic grants: available" in text())
    effective = text()
    assert "Recorded mode: Auto" in effective and "Remaining: 3 grants" in effective
    assert "action timeout: 10 seconds" in effective
    capture("stock-permissions-effective.png")
    click("Close permissions")
    (ROOT / "result.json").write_text(
        json.dumps(
            dict(
                prompt_id=prompt_id,
                task_id=task_id,
                automatic_task_status_updates=True,
                pending=pending,
                effective=effective,
                unmodified_packaged_prompt=True,
                app_observer_injected=False,
                physical_input_provenance=None,
            ),
            indent=2,
        )
        + "\n"
    )
    if args.duration == 900:
        entry, editor = wait(editable)
        canary = 'Human draft held while the private browser runs'
        assert editor.setTextContents(canary)
        human_window = wait(lambda: focused_window('mano'))
        (ROOT / 'workspace-report-canary-ready').touch()
        ready = ROOT / 'workspace-report-ready.json'
        wait(ready.is_file, timeout=240)
        expected = json.loads(ready.read_text())
        assert focused_window('mano') == human_window
        draft = entry.queryText()
        assert draft.getText(0, draft.characterCount) == canary
        click('View verified result')
        wait(lambda: f"Artifact: {expected['artifact_id']}" in text())

        def preview_digest():
            for node in tree():
                if node.name == 'Result preview':
                    content = node.queryText()
                    if content.characterCount:
                        displayed = content.getText(0, content.characterCount)
                        return hashlib.sha256(displayed.encode()).hexdigest()
            return None

        observed = wait(preview_digest)
        assert observed == expected['sha256'], observed
        capture('workspace-report-window.png', 'Verified result')
        click('Close result')
        result_path = ROOT / 'workspace-report-window.json'
        staging = result_path.with_suffix('.tmp')
        staging.write_text(json.dumps(dict(prompt_id=prompt_id, task_id=task_id,
            artifact_id=expected['artifact_id'], preview_sha256=observed,
            human_entry_preserved=True, human_focus_preserved=True,
            focused_prompt_window_id=human_window, focus_scope='human Sway window',
            human_driver='isolated native GTK accessibility test', physical_input_provenance=None))
            + '\n')
        staging.replace(result_path)


if __name__ == "__main__":
    main()
