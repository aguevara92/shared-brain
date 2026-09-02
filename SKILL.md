---
name: shared-brain
description: Share this Claude OS workspace with another person over Drive or Dropbox without a Claude Team licence. Identifies who is at the keyboard by machine, gives each person read-and-write access to specific business areas (finance, clients, marketing, content, ops), writes down every change with a name, and seals the rulebook so a hand edit is caught. Use when the user wants to add a family member, assistant, or collaborator to the workspace, asks "who did what", "what can X see", mentions team mode, per-area permissions, or types /shared-brain.
---

# shared-brain

Identity, per-area permissions and a signed audit trail for a Claude OS workspace shared by more than one person. No Claude Team plan needed. Full design: `references/security-model.md`.

Team mode is **off** until `/shared-brain init` runs. When off, every hook is silent and this skill does nothing.

## Commands

All commands: `python3 "$CLAUDE_PROJECT_DIR/.claude/skills/shared-brain/scripts/sb.py" <command> ...`

| Command | Who | Does |
|---|---|---|
| `init --name "Full Name"` | anyone, once | Turns team mode on. The person who runs it becomes admin. |
| `status` | anyone | Who am I, my role, open/closed areas, member list, pending machines. |
| `identify --name "Name"` | called by the hook, not by hand | Binds this machine to a pre-registered member, or files it as pending. |
| `add "Name" [--role guest]` | admin | Pre-registers a person. Prints the one-line message to send them. |
| `role <member-id> <role>` | admin | Changes someone's role. Takes effect next session. |
| `remove <member-id>` | admin | Deactivates a member. History is kept, not deleted. |
| `log <member-id\|all> [7d\|24h\|2w] [--denied]` | admin | What that person did, or tried and was denied. |
| `areas` | anyone | Lists the business areas and the paths in each. |
| `harden <area> [--yes]` | admin | Moves an area out of the shared folder entirely (hard tier). Dry-run without `--yes`. |
| `soften <area> [--yes]` | admin | Undoes `harden`. |
| `doctor` | anyone | Signature check, sync-conflict scan, unresolved invites. |
| `sign` | admin only, on the admin's machine | Re-seals the team files. Run this after any LOCKDOWN message. |
| `verify` | anyone | Just the signature check. |

## What to do when a hook tells you something

The hooks print `SHARED-BRAIN: ...` lines. Act on them, do not improvise around them:

- **`UNKNOWN MACHINE`**: ask the user their name, in these exact words if nothing better fits: "This computer is new to the shared brain. What is your name?" Then run the `identify` command it gives you, and read its reply back to the user. Do this before anything else in the turn.
- **`LOCKDOWN`**: tell the user the team files were changed by hand and the workspace is locked until the admin signs. Do not attempt to read or fix `team/*.json` yourself. Do nothing else until the user tells you the admin has run `/shared-brain sign`.
- **`... closed to <id> (<role>)`**: tell the user the area is closed to them and why. Do not try a different tool, a different phrasing, or Bash to get at the same file. Suggest asking the admin for `/shared-brain role`.
- **`<n> pending machine(s)`** (admin only): mention it, offer to run `/shared-brain status` to see who.
- **`add "author: <id>" to the frontmatter`**: add that line to the note(s) named, then let the turn end normally.

## Rules

- Team files (`team/*.json`) are **never** edited directly, by you or by the human, admin included. Every change goes through a `/shared-brain` command. This is enforced by a hook, not just a suggestion.
- Every journal note you create while team mode is on carries `author: <member-id>` in its YAML frontmatter.
- Never suggest working around a closed area with Bash, a script, or a different tool. If the hook said no, the answer is no; say so and stop.
- Do not hand-edit `team/areas.json` to add or remove business areas. That is the admin's call, made explicitly (there is no command for it yet in v1 - tell the admin to ask for it if they want the map changed).
