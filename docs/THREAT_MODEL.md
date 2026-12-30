# Threat model

tattlebox limits the damage from an agent that is buggy, over-eager, or misled by text it reads.
It relies on the Linux kernel, rootless Podman and this code. A kernel or Podman escape defeats it.
For code you believe is actively malicious, use a virtual machine.

## How it works

- The box runs as a normal user with no capabilities, on a network with no route out and no DNS.
- Its only neighbour is a proxy that accepts HTTPS to allowed names. It refuses names that resolve to
  private addresses, and checks that the name inside the TLS handshake matches the approved one.
- The proxy writes its log outside the box. Your allowlist and answers are also kept outside.
- `.git` is a copy with stored passwords removed. New commits leave as a git bundle, created in a second
  box with no network, and are checked on import. Hooks and settings are never copied back.

## Known gaps

- **Allowed sites are exits.** What the agent can read, it can send to an allowed site, including its own
  login token. Allowing a site such as `github.com` or a package registry adds an exit.
- **Contents are not inspected.** The proxy sees names and sizes only. Routing tricks inside an encrypted
  connection to a shared CDN are not detected.
- **Secrets are found by filename.** Secrets in other files, in git history, or created during the session
  are visible. `node_modules`, `.venv`, `venv` and `.git` are not searched.
- **Project files can run code later.** The agent can edit a Makefile or `package.json` that you then run,
  or create a git repository in a subfolder. The summary flags common cases, not all. Review changes.
- **Box settings are shared between projects.** Chats are stored per project, but Claude's login, settings
  and prompt history inside the box are common to all of them.
- **The box is not anonymous.** The agent can see hardware details such as the CPU model and kernel
  version, and sites it contacts see your public IP address.
- **File changes are found by size, time and mode.** An agent that restores all three can hide an edit.
- **The setup trusts its sources.** It installs the current Fedora image, Fedora packages and Claude Code
  without pinning versions.
- **SELinux labels.** On SELinux systems, Podman relabels the project folder so the box can use it.
