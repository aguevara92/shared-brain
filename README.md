# shared-brain

Share a Claude Code workspace with someone else, without a Claude Team licence. The folder travels over GitHub (recommended, with [git-autosync](https://github.com/aguevara92/git-autosync)), Google Drive or Dropbox; the setup asks which one.

Claude Code already keeps a project's memory in plain markdown and JSON files. `shared-brain` adds what a synced folder alone does not: it knows who is at the keyboard, gives each person read-and-write access to specific parts of the project, writes down what everyone did, and seals its own rulebook so a hand edit gets caught instead of silently taking effect.

## How the folder travels

The setup starts with one question: GitHub, Google Drive or Dropbox?

- **GitHub (recommended).** A private repo plus [git-autosync](https://github.com/aguevara92/git-autosync), which commits and pushes everyone's changes on its own every ~10 minutes. You get a full history, clean merges when two people edit the same file, and `harden` keeps a sensitive area off GitHub entirely (run it before the first push: git keeps every version it ever pushed). About 15 minutes of setup; Claude walks it step by step.
- **Google Drive or Dropbox.** No setup beyond sharing the folder. The cost: two people saving the same file at once leaves a "conflicted copy", and nothing records old versions. A team file that arrives a moment before its seal is treated as a sync in progress, not tampering: Claude waits and unlocks on its own.

Never both at once: a git repo inside a Drive or Dropbox folder gets corrupted by the sync client. `doctor` checks for that and for a missing git-autosync.

## What it does

- **Identity by machine, not password.** The first time a new computer opens the shared folder, Claude asks "what is your name?" and remembers the answer for that machine.
- **Permissions per area, not per file.** Define business areas (finance, clients, marketing, whatever your project has), and which roles can work in each. A person in an area works in it fully; outside it, Claude will not touch it for them, no exceptions and no workarounds.
- **A signed audit trail.** Every edit is logged with who did it and when. Ask what someone did this week and get a real answer.
- **A sealed rulebook.** The file that says who is admin and who can access what is cryptographically signed. Anyone editing it by hand breaks the seal, and the whole workspace locks until the admin re-signs it.

## What it does not do

It does not hide files from someone who already has the synced folder. A closed area stops *Claude* from reading it; it does not stop someone opening the file directly in Finder or a text editor. If a folder genuinely must not reach someone's disk, use `harden` to move it out of the sync entirely - see [SECURITY.md](SECURITY.md) for the full explanation and what to do about it.

Read [SECURITY.md](SECURITY.md) before relying on this for anything sensitive. It explains the threat model honestly, including the parts this cannot protect against.

## Install

See [INSTALL.md](INSTALL.md). Short version: copy this folder into a project's `.claude/skills/`, wire four hooks into `.claude/settings.json`, then run `/shared-brain`. It asks how the folder should travel and walks the setup, ending with `init --name "Your Name" --transport github`.

Requires Python 3 and the `ssh-keygen`, `ioreg`, `scutil` commands - all present on macOS by default. No packages to install.

## Commands

| Command | Who | Does |
|---|---|---|
| `init --name "Full Name" --transport github\|drive\|dropbox` | anyone, once | Turns it on. The person who runs it becomes admin. |
| `transport [github\|drive\|dropbox]` | anyone reads, admin sets | Shows or changes how the folder travels, and what is wrong with it. |
| `status` | anyone | Who am I, my role, open/closed areas, the member list. |
| `add "Name" [--role guest]` | admin | Invites someone. Prints how to share the folder (GitHub collaborator, or Drive/Dropbox share) and the message to send them. |
| `role <member-id> <role>` | admin | Changes a role. |
| `remove <member-id>` | admin | Deactivates a member. History is kept. |
| `log <member-id\|all> [7d\|24h\|2w] [--denied]` | admin | What that person did, or tried and was denied. |
| `areas` | anyone | The business areas and the paths in each. |
| `harden <area> [--yes]` | admin | Moves an area out of the shared folder entirely; on GitHub also into `.gitignore`. |
| `soften <area> [--yes]` | admin | Undoes `harden`. |
| `doctor` | anyone | Signature check, sync-conflict scan (Dropbox "conflicted copy", Drive/iCloud numbered twins), transport check, unresolved invites. |
| `sign` | admin, admin's machine only | Re-seals the team files after a lockdown. |
| `verify` | anyone | Just the signature check. |

Full behaviour and the exact message Claude sees on each hook: [SKILL.md](SKILL.md).

## Why this exists

Claude Team and Claude Enterprise give you seats, SSO, and a usage dashboard. Neither gives per-person permissions on files inside a project, and neither gives a per-file "who changed what" trail. If two or three people want to share one Claude Code workspace without paying for a team plan, and without every file being wide open to everyone, nothing off the shelf did this. `shared-brain` is stdlib Python, no service, no network call, no dependency beyond tools already on your Mac.

## License

MIT. See [LICENSE](LICENSE).
