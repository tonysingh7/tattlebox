# Threat model

tattlebox limits the damage from an agent that is buggy, over-eager, or misled by text it reads.

## What it relies on

The Linux kernel, rootless Podman, and this code. A kernel or Podman escape defeats it. For code you
believe is actively malicious, use a virtual machine.

## Known gaps

- **Contents are not inspected.** The proxy sees hostnames and byte counts, not decrypted traffic.
- **Allowed hosts are exits.** Anything the agent can read, it can send to an allowed host. The agent's
  own login token is inside the box. Allowing `github.com` or a package registry adds more exits.
- **Hostnames can mislead.** The proxy checks the name requested, not the TLS certificate or SNI. A shared
  CDN behind an allowed name could route elsewhere.
- **Hiding secrets is by filename.** Keys in other files, in git history, or in files created during the
  session are visible. `node_modules`, `.venv`, `venv` and `.git` are not searched.
- **Project files can run code later.** The agent can edit a Makefile or `package.json` that you then run.
  The receipt flags common cases, not all. Review the diff.
- **`--commits` is weaker.** Hooks, config and existing submodules stay read-only, but other files in `.git`
  become writable, and git has ways to redirect its config through them.
- **A project without `.git`** can have one created by the agent. The receipt warns about this.
- **The box is not anonymous.** The agent can still see hardware details such as the CPU model and kernel
  version, and your public IP address is visible to hosts it contacts.
- **The receipt compares size, time and mode.** An agent that restores all three can hide a file edit.
  Network entries are written outside the box and cannot be edited from inside it.
- **SELinux labels.** On SELinux systems, Podman relabels the project folder so the box can use it.
