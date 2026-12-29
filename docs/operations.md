# Development operations

## Reproduce safely

Use local Python unit tests for evidence, disk and merge contracts. Use GitHub
Actions `CI` for real Linux probes. Workflow dispatch also runs the lab. Only an
explicit disposable CI runner should set `MANO_DISPOSABLE_CI=1`.

The lab downloads Debian's current genericcloud image via HTTPS, checks its
SHA512 manifest, and stores that manifest in evidence. This detects download
corruption; the manifest is retrieved from the same trusted HTTPS origin and is
not yet a separately signature-verified release provenance chain.
APT security updates remain enabled; installed versions are recorded. Require
bubblewrap >= 0.12.0-1~deb13u1 and xdg-dbus-proxy >= 0.1.6-1+deb13u3 on Debian 13.
Never downgrade these floors for a green test.

The VM has 4 GiB RAM, two vCPUs, 12 GiB sparse bootstrap, 2 GiB btrfs data and 6 GiB btrfs root disks.
After preparation, a second boot uses the installed Debian kernel/initrd and real
btrfs root; the bootstrap disk is read-only and hash-checked.
SSH is key-only, forwarded on runner loopback; keys never leave the runner.
Only `git archive HEAD` enters the guest, not the runner home or CI secrets.
The VM is killed on script exit. Evidence artifacts expire after seven days.
No image or private SSH key is uploaded.

## Storage

`PYTHONPATH=src python3 -m mano_lab.cli disk .` reports disk capacity. Warn when
free space is below 20 GiB or usage is >=90 percent. Refuse new large downloads
below 10 GiB. The VM launcher checks its runner filesystem before downloads.
The assistant also checks the Mac between implementation chunks. These are active
work checks; no background automation or deletion is silently installed.

In the GitHub disposable job, the lab records the run/job/attempt and file identities
of its three first-VM images. After all uses and evidence exports finish and QEMU
has exited, it releases only those owned regular files before starting the clean
package VM. The untouched `runtime-pristine.qcow2` base and all evidence remain.
The existing 10 GiB admission guard still applies after release. The artifact's
`released-vm-images.json` records the exact filenames and observed free space.
Other hosts retain their images; the helper does not release files on a personal
Mac, as Root, or outside the matching GitHub workspace. This is a CI lifecycle
operation, not user-data cleanup.

## Merges

Only main's seed specification was pushed directly to establish the empty repo.
All implementation uses PRs. Run `python3 scripts/merge_checked.py PR_URL` after
checks settle. It requires every check to succeed, all required checks to exist,
an up-to-date mergeable PR, and a matching current head. No admin bypass.

## Rollback

Revert implementation through a new tested PR. The guest is disposable; do not
reuse its disk outside the lab. No runtime services are installed on the Mac.

## Prototype human permission command

On an installed Debian prototype, the configured human can use their terminal to
review a workspace profile for a request ID from the prompt UI:

```sh
PYTHONPATH=/usr/lib/mano-os python3 -m mano_prompt.mode PROMPT_ID auto --duration 60 --max-actions 4 --max-timeout 10
PYTHONPATH=/usr/lib/mano-os python3 -m mano_prompt.mode PROMPT_ID --status
```

Review the broker-owned scope before confirming and entering the OS password.
Cancel makes no new profile active. Keep the printed request key after an uncertain
acknowledgement; explicitly retry with --request-key KEY and identical arguments.
The command never retries automatically. Status shows availability for new automatic grants;
a historical approval is insufficient. Issued grants and running work may remain
when a count is exhausted; use independent Stop to revoke them. Full Access remains workspace-only in this
prototype, with no additional host data, network, credentials or privilege. These
commands require the installed Linux human TTY; they are not runnable on this Mac.
See architecture/0083-trusted-mode-selection.md for protocol and acceptance limits.

## Prompt permission management

After a request is acknowledged, the prompt refreshes its broker-backed status
every five seconds. Status reads show the task journal and pending approvals;
they do not resubmit the request, approve work or execute an action. The manual
Check request status button remains available. Reads do not overlap, late replies
cannot replace a newer request, and closing the window stops its refresh timer.
An unavailable status keeps the last acknowledged details visible.
An uncertain submission pauses reads and permission proposals until its retry is
acknowledged; any retained details are labeled as the previous request.

Once request status shows a provisioned task, open Permissions to inspect
availability for new automatic grants and propose a bounded mode. Selecting a mode
or requesting review does not activate it. The pending approval ID and fixed
terminal-review command are shown; review the exact broker-owned terms and complete
PAM only in your trusted human terminal. The window never asks for your password.
Refresh permissions after terminal approval. An old approval does not prove current
authority. Keep the same limits when explicitly retrying an uncertain request.
Closing the window leaves any server-side pending challenge to expire; it does not
approve or revoke it. Independent Stop revokes authority and running work.

## Approve a task model budget

For a provisioned task, run `mano-budget PROMPT_ID --money-micro-usd AMOUNT --tokens COUNT`
from your enrolled human terminal. One US dollar is 1,000,000 micro-dollars.
Review the task and both limits before confirming with native PAM. This budget
only authorizes spending within the approved limits. Disclosing a prompt or
captured output to the model still requires a separate approval.

If acknowledgement is uncertain, reuse the printed `--request-key` with the
same prompt ID and limits to recover the existing request.

## View a verified result

For an acknowledged request with a workspace, **View verified result** opens a
read-only preview of the first checked artifact from its latest verified action.
The broker checks the original verification reference, stored bytes and task owner
before returning a bounded preview. A published file or exit-zero command without
artifact verification is not offered as a verified result.

The window shows the file, action/artifact identity, full snapshot hash and size,
plus up to 4096 bytes of literal text. Longer results are labeled as truncated;
binary data has no text preview. This is the verified historical snapshot, not a
fresh read of a possibly changed workspace and not proof that the entire task is
complete. Reads do not run commands, disclose anything to a model, approve work,
or create grants. Closing the dialog or submitting a new request discards its late
replies. An uncertain submission must be acknowledged before viewing a result.

## Independent human Stop

On the installed Debian prototype, run `/usr/libexec/mano-stop` from the configured
human account. Super+Shift+Backspace in the human Sway session requests the same fixed
native operation independently of GTK and the Python core. Use the terminal command
to see its acknowledgement; the shortcut's output is logged by the compositor.
A successful reply means new work is latched off and task termination was requested.
It is not a task-completion or independently verified process-exit claim. If no reply
is acknowledged, use the trusted recovery terminal. Rearm still requires separate
protected-terminal PAM authentication, and never revives old grants. Physical key
validation remains deferred while development uses CI VMs.

## Prototype Debian runtime package

The package targets Debian13 amd64 and Python3.13. Build only in the Linux CI guest
or a matching build environment; the builder refuses this Mac. Build dependencies
include gcc, libc6-dev, libpam0g-dev, libjson-c-dev, libsystemd-dev, libseccomp-dev,
pkg-config, python3-pip and dpkg. Download binary wheels with the committed hashes,
then build offline:

```sh
python3 -m pip download --only-binary=:all: --require-hashes -r packaging/runtime/requirements.lock -d wheelhouse
python3 scripts/build_runtime_deb.py --wheelhouse wheelhouse --output dist
```

On a disposable Debian test installation, install the generated unsigned prototype
with `sudo apt install ./mano-runtime_0.1.0~prototype2_amd64.deb`. Installation creates
locked service accounts and fixed directories; it starts no runtime service, ships
no API key, and leaves provider/model/pricing/controller/egress defaults disabled.
Existing manual runtime files require explicit operator reconciliation first.

From the trusted Root terminal, run `mano-runtime-setup EXISTING_LOGIN --enable`
to enroll the existing human and explicitly enable/start the fixed runtime target.
Use `--start` for this boot only, or omit both flags to enroll without activation.
Log out and back in for group membership. Select the optional "mano prototype"
Wayland session or run `sway -c /usr/share/mano-runtime/human-sway.conf` from a fresh
human session with its own D-Bus/runtime environment. The original desktop default
is not changed. The controller timer and paid model configuration remain separate.

Run `mano-doctor` as the ordinary user to check CPU availability, memory, swap,
root storage, firmware and graphics render devices before enabling the runtime.
Use `mano-doctor --json` to collect the same readings for troubleshooting.

The package includes `mano-prompt`, `mano-mode`, `mano-approve`, Root `mano-task`
and `mano-core-step`, and `/usr/libexec/mano-stop`. Human prompt submission is intent;
it does not itself provision a task or approve execution. Root task provisioning
and trusted human PAM review remain required. The accepted package witness uses an
explicit deterministic mock plan; it is not live AI/provider execution.

The Root command `mano-provider-setup` installs a first provider credential
from the trusted Linux terminal. Start the runtime explicitly, use independent
Stop from the enrolled human session, then run the command from the Root console
once Stop has drained the core cgroup. Enter the key at both hidden prompts.
Setup stores the key in a private Root file and refuses to replace an existing
credential. Provider, pricing, egress and controller activation require separate
configuration. Leave Stop latched until that configuration has been reviewed.

Reinstall/upgrade stops the runtime and latches Stop when it is active; it does not
silently restart or rearm. Start explicitly after reviewing the preserved Root
configuration, then use the separate authenticated rearm procedure if appropriate.
Removal disables/stops the runtime and removes its code while retaining generated
human policy, credentials, workspaces and journal data. No package removal script
deletes those data or recycles task identities. Signed distribution, cross-version
migration, full workflow/release and physical installation gates remain unfinished.

## Clean Debian package/reboot CI witness

The additional CI stage boots a separate untouched Debian13 image, installs the
prototype with apt and no recommendations, and enrolls the existing ordinary CI
login. Only the .deb and explicit private test scripts enter that VM. Driver-only
python3-pyatspi is installed separately after runtime dependency resolution.
The packaged Sway config and prompt wrapper run unchanged, without an app observer
or Python-path override. The stage checks actual GUI/PAM/mock task behavior, powers
off, boots again, and requires automatic runtime-target activation and denial of an
old, still-unexpired unused grant while task data persist. It then checks a fresh
postboot workflow and native human Stop. Physical input, login-manager integration,
hardware performance and the full original distribution gates remain separate.

## Sign in to the installed development image

After a fresh install, the login screen opens the prompt-only Sway session for
the authenticated Debian user. The development image uses `greetd` on VT 7.
Use the separate console on VT 1 for root enrollment and recovery. The login
screen leaves the runtime disabled until you explicitly enroll and enable it.
The ISO's live session continues to use its console login.

## Verify release media before installation

Publish a `SHA256SUMS` file containing only the chosen runtime package and ISO.
Generate it from their basenames in the release directory. Sign it on the
release signing machine with the approved OpenPGP key.

```sh
sha256sum mano-runtime_VERSION_amd64.deb mano-os_VERSION_amd64.iso > SHA256SUMS
gpg --local-user "$MANO_RELEASE_FINGERPRINT" --digest-algo SHA256 \
    --output SHA256SUMS.sig --detach-sign SHA256SUMS
```

Obtain the approved full primary key fingerprint and exported public keyring
through the release trust channel. Run the verifier on both downloaded files.

```sh
python3 scripts/verify_release_media.py --manifest SHA256SUMS \
    --signature SHA256SUMS.sig --keyring mano-release.gpg \
    --fingerprint "$MANO_RELEASE_FINGERPRINT" \
    --package mano-runtime_VERSION_amd64.deb --image mano-os_VERSION_amd64.iso
```

The verifier needs Python 3.11 or newer and `gpgv`. A successful run confirms
the signature and both file digests. This is a release verification procedure.
Current prototype CI packages are unsigned, and CI exercises signing with an
ephemeral test key.

## Development ISO recovery console

Select **mano-OS recovery console** from the ISO boot menu. The entry uses the
live image in text mode, disables live persistence, and masks the runtime
target for that boot. Use the console to inspect the system before choosing
any repair or rollback operation.

## Guided installation filesystem

The development ISO offers Btrfs as the guided installer default. Choose the
target disk and confirm the partitioning in Debian Installer. Btrfs provides
the root subvolume used by the installed-system snapshot checks.
