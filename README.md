# tattlebox

**Run your AI coding agent in a box. Get a receipt of what it touched.**

```
$ cd my-project
$ tattlebox
  ...Claude Code runs as normal...

----- tattlebox receipt -----
Network
  allowed  api.anthropic.com     14x  1.2 MB sent, 310.4 KB received
  blocked  example.com            1x  not on the allowlist
Files    1 added, 2 changed, 0 deleted
Hidden   .env
Check    can run code on your machine, review first: package.json
```

*(Illustrative output. Run it to get your own.)*

## Install

Needs Linux, Podman, Python 3 and git. No sudo, no daemon, no Python packages.

```sh
git clone https://github.com/tonysingh7/tattlebox && cd tattlebox && ./install.sh
```

Then run `tattlebox` in any project. The first run builds the box, which takes a few minutes.

## What it does

- **Hides your computer.** The agent sees the current project, not your home folder, SSH keys or other repos.
- **Controls the network.** The only way out is a logging proxy with an allowlist. Your home network is unreachable.
- **Hides secrets.** `.env`, private keys and similar files look empty to the agent.
- **Protects git.** `.git` is read-only, so the agent cannot plant hooks that run later on your machine.
- **Tells on it.** Every session ends with a receipt, saved in `~/.local/state/tattlebox`.

## Don't trust this README

```sh
tattlebox doctor
```

This tries to break out of the box in 16 ways, checks that the receipt is right, and shows the results.

## See what telemetry does

Optional agent telemetry is off by default. Turn it on for one session and compare:

```sh
tattlebox -- -p "say hi"
tattlebox --telemetry -- -p "say hi"
tattlebox receipt --markdown    # a version to share, without file names
```

## Commands

| Command | |
|---|---|
| `tattlebox [-- ARGS]` | run Claude Code here |
| `tattlebox shell` | open a shell in the box |
| `tattlebox allow HOST` | allow a host in every project |
| `tattlebox --allow HOST` | allow a host for one session |
| `tattlebox --show FILE` | don't hide this file |
| `tattlebox --commits` | let the agent commit (weaker protection) |
| `tattlebox hosts` / `receipt` / `doctor` | list allowed hosts / show the last receipt / test the box |
| `tattlebox update` / `clean` | rebuild with the latest agent / remove leftovers from a crash |

Package registries are blocked until you allow them, for example `tattlebox allow pypi.org`.

## What it can't do

It shows **where** data goes and **how much**, not **what is in it**. Your prompts and any files
the agent reads still go to the AI provider. Hidden data sent to an allowed address would show up
only as bytes. It does not cover desktop or phone apps. Read [THREAT_MODEL.md](THREAT_MODEL.md).

## Why

In December 2026, Anthropic [ended a hidden device-data test](https://www.cnbc.com/2026/12/29/anthropic-claude-desktop-fraud-test-privacy-backlash.html)
in Claude Desktop after a backlash. tattlebox would not have caught that: it was a different app.
But agents run with your permissions, and you should be able to check them without taking anyone's word.

## Similar projects

[agent-sandbox](https://github.com/mattolson/agent-sandbox) covers more agents, and
[ccbox](https://github.com/guimou/ccbox) is another Podman box for Claude Code.
tattlebox aims to be small enough to read in one sitting, with a receipt at the end.

## Uninstall

```sh
./install.sh --uninstall
podman volume rm tattlebox-claude                        # saved login
podman rmi $(podman images -q localhost/tattlebox)       # the box
rm -r ~/.local/state/tattlebox ~/.config/tattlebox       # receipts and allowlist
```

MIT licensed. Not affiliated with or endorsed by Anthropic.
