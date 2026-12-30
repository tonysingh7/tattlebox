# Threat model

tattlebox limits the damage from an agent that is buggy, over-eager, or misled by text it reads.
It relies on the Linux kernel, rootless Podman and this code. A kernel or Podman escape defeats it.
For code you believe is actively malicious, use a virtual machine.

## How it works

- The box runs as a normal user with no capabilities, on a network with no route out and no DNS.
- Its only neighbour is a proxy that accepts HTTPS to allowed names. It refuses names that resolve to
  private addresses, and checks that the name inside the TLS handshake matches the approved one.
- Traffic to `api.anthropic.com` is opened by the proxy, on your computer, using a certificate made for that session.
  It records request types and sizes, stops requests containing values from hidden files, and passes everything else on
  unchanged, including your login, which it does not store.
- The proxy writes its log outside the box. Your allowlist and answers are also kept outside.
- `.git` is a copy that keeps only basic settings: no passwords, commands or aliases. New commits leave as a git bundle, created in a second
  box with no network, and are checked on import. Hooks and settings are never copied back.

## Known gaps

- **Allowed sites are exits.** What the agent can read, it can send to an allowed site, including its own
  login token. Allowing a site such as `github.com` or a package registry adds an exit.
- **Inspection is limited.** Only `api.anthropic.com` is opened; for other sites the proxy sees names and sizes. Secrets are
  recognized by name (such as `API_KEY=`) or by looking random, and matched as plain text. Unusual ones are missed, and
  encoding or splitting one gets past the check. Routing tricks inside an encrypted
  connection to a shared CDN are not detected.
- **Secrets are found by filename.** Secrets in other files, in git history, or created during the session
  are visible. `node_modules`, `.venv`, `venv` and `.git` are not searched.
- **Worktrees and submodules.** There `.git` is a small file pointing elsewhere. The box can read that path but not
  follow it, so Claude can edit files but can't use git.
- **Your git name and email** are given to the box, so that commits carry them.
- **Project files can run code later.** The agent can edit a Makefile or `package.json` that you then run,
  or create a git repository in a subfolder. The summary flags common cases, not all. Review changes.
- **A project can affect its own future sessions.** Claude's settings, memory and chats are kept per project,
  so a bad project cannot reach another one, but what it plants for itself persists. Delete that project's
  `tattlebox-home-...` Podman volume to start clean.
- **The login lives in the box.** Each project has its own, made on Claude's own login screen. A hostile project can
  read its own login but not another project's. Revoke it in your Claude account if in doubt.
- **The record can be cut short, but not silently.** Hostile code could try to crash the guard. That also cuts off the
  network, and the summary then warns that the list may be incomplete.
- **Only plain HTTP/1.1 requests reach Claude's API.** WebSockets and anything ambiguous are refused.
- **The box is not anonymous.** The agent can see hardware details such as the CPU model and kernel
  version, and sites it contacts see your public IP address.
- **File changes are found by size, time and mode.** An agent that restores all three can hide an edit.
- **The setup trusts its sources.** The ready-made base is built from `box/Basefile` by GitHub Actions and pinned by its
  exact contents, so it cannot change unnoticed. Check where it came from with
  `gh attestation verify oci://<address in box/versions.json> --repo tonysingh7/tattlebox`. Claude Code is installed from
  Anthropic at a tested version, by Anthropic's own install script, which is not pinned. `tattlebox update` switches to
  the newest Claude Code. The base does not fix itself: a new one is built and tested monthly,
  released once the maintainer approves it, and reaches you when you run `tattlebox update`. That command asks GitHub for
  the newest approved version, which is the only network request tattlebox makes for itself besides downloading the box.
- **SELinux labels.** On SELinux systems, Podman relabels the project folder so the box can use it.
