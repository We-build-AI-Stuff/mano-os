# Private agent desktop

The `desktop.open` capability starts a task-owned Sway desktop using a private
headless Wayland output. A human approves the exact geometry, lifetime, input
budget and kernel resource budget. Workspace permission profiles do not grant
this capability. Opening does not accept an executable, environment, host display
socket, bus address or arbitrary compositor command.

The Core SDK in `mano_core.desktop` supports readiness, window inspection, opening
a terminal or a workspace ODT in Writer, focusing a session window, text input,
named keys, pointer input, workspace PNG screenshots and closing. Input uses the existing approved PTY
transport and its durable input journal. A lost or partial acknowledgement makes
the SDK refuse further desktop input; it never automatically repeats a command.
Native Stop remains independent of this SDK and kills the owned task cgroup.

Each desktop is limited to 512 MiB and 50 percent of one CPU, with a maximum
lifetime of 120 seconds. The process and thread ceiling is 96 for a standard
desktop and 144 for an approved browser desktop. The request may lower these
limits.
Only one desktop may occupy the launcher, and the existing total of two task
groups remains. Ordinary terminal ceilings remain 128 MiB, 24 processes and
20 percent CPU. The launcher parent allows 768 MiB, 192 processes and threads, and one CPU
to accommodate one desktop, one ordinary task and its control process.

The runtime package installs the fixed worker and protocol read-only under
`/usr/lib/mano-desktop` and depends on Sway, Foot, grim, wtype,
`libreoffice-writer` and `libreoffice-gtk3`. Worker startup requires an unprivileged Linux user namespace, no capabilities, NoNewPrivileges,
seccomp and the externally owned task guard. It uses the existing task sandbox;
ordinary terminal and Writer sessions retain the default namespace restrictions.
Browser mode permits additional user, PID and network namespaces inside the
task sandbox so Chromium can initialize its own renderer sandbox. The browser
guard checks that `/proc` belongs to a fresh PID namespace and allows writes
across that private mount so Chromium can set up child identity maps.
Bubblewrap masks `/proc/sys`, `/proc/irq`, `/proc/bus`, and
`/proc/sysrq-trigger`. Kernel permissions still apply to individual files.
The other filesystem and network restrictions remain in force.
Every control response remains untrusted and reports `effect_verified: false`.
A screenshot checksum establishes its bytes, not whether a user goal succeeded.

## Current verification boundary

Portable tests cover request bounds, budget separation, fixed worker translation,
response identity, geometry, partial/lost input acknowledgements and refusal to
run the worker or Root coordinator on macOS. They do not prove a working GUI.

The disposable Linux CI exercise requests native PAM approval, rejects changed
arguments and wrong callers, opens a mapped Foot terminal through the production
SDK, types a workspace marker through the virtual keyboard, checks the marker
independently and exports `private-desktop.png`. It also checks the kernel limits,
the screenshot checksum, replay behavior and descendant drainage after close.
The [native integration run](https://github.com/We-build-AI-Stuff/mano-os/actions/runs/42090441676)
also verified the installed private desktop on stock Debian before and after a
real reboot. Browser integration, physical input and concurrent human-desktop
focus checks remain open.

## Frozen desktop Stop

The follow-up fixture places the private GUI in the existing public interactive
Stop slot beside the long-running ordinary task. It keeps the two-job launcher
limit intact. Through the mapped Foot terminal, virtual keyboard input starts a
forked child that becomes a new session leader. Root independently checks the
workspace PID marker, process ownership/cgroup membership and session ID.

The coordinator records the Sway, Foot and other task process IDs and freezes all
of them before freezing the broker and launcher. The native integration run
verified that the human Stop client drained the task cgroups despite those
freezes and denied new input. The desktop action remained unknown and unverified.
Restart plus human rearm did not restore the old input authority.

## Writer

The `writer` command opens an existing workspace ODT in the approved desktop.
It launches LibreOffice Writer through GTK Wayland with a fresh profile in the
desktop runtime directory. The sandbox provides Debian's pristine Writer registry
from the read-only package tree. The SDK can focus the resulting window, type an edit,
save with Control+S and capture the canvas. The VM fixture verifies the saved
paragraphs independently and exports the ODT and screenshot for inspection.
The native integration run verified both saved paragraphs in the exported ODT.

An approved desktop can export its saved Writer document using
`writer_export_pdf` with a new workspace-relative `.pdf` path. The worker
converts the document in a fresh LibreOffice profile inside the task sandbox.
The VM probe compares the exported text with the saved ODT and checks the
file hash independently.

## Approved browser page

A desktop proposal can include `browser_path`, a workspace-relative HTML path.
That path is part of the exact human approval. Changing it requires another
approval. Browser mode starts system Chromium with a fresh Playwright profile
on the private Wayland output and uses a local pipe for automation.

Browser sessions provide `browser_click` for an exact button name and
`browser_text` for an element's test ID, alongside status, screenshot and close.
The SDK and worker reject terminal launches and raw desktop input in this mode.
Before semantic input, the worker checks that the page is still at its approved
URL. The worker checks Chromium's command line, TCP listeners and the kernel
filter count of each renderer.

The [Debian run for PR #165](https://github.com/We-build-AI-Stuff/mano-os/actions/runs/46809456705)
verified the static page, semantic input, renderer filters, and task cleanup.

### Workspace API

An exact desktop approval can also name `browser_api_socket`, a socket at
the workspace root such as `private-api.sock`. A separately approved
terminal action can serve that socket using Unix `SOCK_SEQPACKET`. The
browser opens the approved HTML at `http://mano-workspace.invalid/`.
The worker serves that page and forwards `GET /api/<name>` as a single
newline-terminated JSON object with `method` and `path`. The service
returns a single newline-terminated JSON object of at most 8192 bytes.

The worker checks both the socket owner and the connected peer UID. It
forwards neither browser headers nor request bodies. Other origins and
HTTP methods are blocked, and the browser sandbox still denies TCP sockets.

On an already approved `DesktopSession`, `verify_browser_change` takes the
button's accessible name, a result test ID, the expected before and after
text, and a workspace-relative PNG path. It checks the initial text before
clicking, sends one click, and captures the screenshot after observing the
expected result. Its trace and screenshot metadata are observations. A
separate broker check establishes any durable result verification. After an
uncertain click or missing outcome, stop the session and reconcile the action
before trying again.
