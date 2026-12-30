<img src="docs/banner.svg" alt="tattlebox: Claude can build, but it can't roam. A receipt shows what was sent to api.anthropic.com." width="100%">

# tattlebox

**One command. Claude can build, but it can't roam.**

[![tests](https://github.com/tonysingh7/tattlebox/actions/workflows/test.yml/badge.svg)](https://github.com/tonysingh7/tattlebox/actions/workflows/test.yml)

```sh
cd my-project
tattlebox
```

That is Claude Code, as usual, inside a sealed box on your computer. It can work on this project.
It can't see your other files, your keys or your home network. When you leave, it tells on itself:

```
tattlebox: files: 1 added, 0 changed, 0 deleted. Contacted 0 sites (0 B sent), blocked 1.
Claude tried to reach example.com. Allow in this project from now on? [y/N]
```

## Install

Linux, with Podman, Python 3 and git. No sudo and no background service.

```sh
git clone https://github.com/tonysingh7/tattlebox && cd tattlebox && ./install.sh
```

The first run downloads a ready-made box and installs Claude Code into it from Anthropic. That takes from
half a minute to a few minutes, depending on your connection. Claude asks you to log in once per project, on its own login screen. Your login passes through
tattlebox's guard on your computer, unchanged, and is never saved or logged by it.

## How it works

<img src="docs/how-it-works.svg" alt="Claude Code runs in a box holding one project. Your keys, other projects and home network stay outside. The only way out is a guard, which allows Claude's sites, blocks others until you agree, and writes a receipt." width="100%">

## What you get

- **Your files stay yours.** Claude sees one folder. `.env` files and private keys in it look empty.
- **Projects can't reach each other.** Each has its own Claude settings, memory and chats.
- **A guarded door.** Only Claude's own sites are reachable. You get one question about anything else.
- **Safe commits.** Claude works on a copy of your git data. Its commits are brought back to your branch;
  git hooks and settings it plants are left behind.
- **Tools when needed.** Python and Node are included. KiCad and ARM compilers are offered when a project uses them.
- **A receipt.** `tattlebox receipt` shows the files changed, the sites contacted, and what kind of requests were
  sent to Claude: chat, telemetry, account and so on.
- **A leak stopper.** If a password or key from a hidden file turns up in a request to Claude, the request is
  stopped. It recognizes common formats, not every possible secret.

This board was generated, checked and exported to Gerbers inside the box, with no sites contacted
([source](examples/led-board/board.py)):

<img src="docs/led-board.png" alt="3D render of a small circuit board with a two-pin header, a resistor and an LED" width="420">

## Example: what does Claude Code send home?

We ran a logged-out `claude -p "say hi"` (version 2.1.358) with its optional telemetry left on, and read the requests:

| Sent to `api.anthropic.com` | Size | What was in it |
|---|--:|---|
| `POST /api/event_logging/v2/batch` | 240 KB | 122 usage events: features loaded, timings, memory use, a device ID and session ID, OS, kernel and chip type |
| `GET /api/directory/server-urls` | 228 B | no body |

We searched the events for the prompt and for the folder path as Claude saw it (`/work`), and found neither. With telemetry
off, which is tattlebox's default, the same command made no connections.

**What this doesn't show:** the run was inside the box, where Claude sees a made-up user name, a generic folder and the box's
own Linux version. It can't tell you whether Claude Code sends your real ones when run normally. It is also one short,
logged-out run, not a full audit. Check it yourself:

```sh
TATTLEBOX_TELEMETRY=1 TATTLEBOX_KEEP=1 tattlebox -p "say hi"
tattlebox receipt        # the summary
ls -t ~/.local/state/tattlebox/*/log/sent    # the exact contents
```

## Don't trust us, test it

```sh
tattlebox doctor
```

It tries to escape, sneak data out, uncover secrets and tamper with git, then prints what happened.

## What it can't do

**Claude can still change or delete files in the project you open.** That is its job. Keep the project in git or backed up.

Claude still has to talk to Anthropic, so **anything Claude reads in this project can be sent there**.
The leak stopper catches accidents, not a determined attacker who disguises a secret. It doesn't cover the Claude desktop
or phone apps, and it can't flash USB devices. No sandbox is perfect: see the [threat model](docs/THREAT_MODEL.md).

## Everything else

```
tattlebox shell      a plain shell in the box
tattlebox receipt    details of the last session (add "share" for a version to paste)
tattlebox doctor     test that the box really holds
tattlebox update     get security fixes and the latest Claude Code
tattlebox forget     forget what you allowed in this folder
```

Claude Code's optional telemetry is off in the box. To see what it does, run
`TATTLEBOX_TELEMETRY=1 tattlebox`, then `tattlebox receipt`. Add `TATTLEBOX_KEEP=1` to also save the contents
of the first 500 requests (without headers) in `~/.local/state/tattlebox`, for you to read. These include your chats.

Session records are deleted after 30 days. Your answers are plain JSON in `~/.config/tattlebox/projects`. To let Claude read a hidden file, add its path to `show` there.

**Remove it:** run `./install.sh --uninstall`. To delete saved data too, remove `~/.local/state/tattlebox`,
`~/.config/tattlebox`, and the Podman images and volumes whose names start with `tattlebox`.

**Similar projects:** [agent-sandbox](https://github.com/mattolson/agent-sandbox) covers more agents;
[ccbox](https://github.com/guimou/ccbox) is another Podman box for Claude Code.

**Help wanted:** testers on macOS and Windows, and support for other agents.

**Credits:** designed and directed by Harsimranjeet Singh, with code written by Claude (Anthropic) in Claude Code.
Review it with that in mind; independent security reviews are very welcome.

**Status:** early release. The checks run on Fedora and Ubuntu (Intel and ARM). A long logged-in session has not been
tested yet, so please report what breaks.

MIT licensed. Not affiliated with or endorsed by Anthropic.
