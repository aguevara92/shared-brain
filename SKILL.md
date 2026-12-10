---
name: shared-brain
description: Share this Claude OS workspace with another person without a Claude Team licence, over GitHub (recommended, with git-autosync), Google Drive or Dropbox. Walks the setup step by step, starting with which of the three to use. Identifies who is at the keyboard by machine, gives each person read-and-write access to specific business areas (finance, clients, marketing, content, ops), writes down every change with a name, and seals the rulebook so a hand edit is caught. Use when the user wants to add a family member, assistant, or collaborator to the workspace, asks "who did what", "what can X see", mentions team mode, per-area permissions, or types /shared-brain.
---

# shared-brain

Identity, per-area permissions and a signed audit trail for a Claude OS workspace shared by more than one person. No Claude Team plan needed. Full design: `references/security-model.md`.

Team mode is **off** until `/shared-brain init` runs. When off, every hook is silent and this skill does nothing.

## Setup: first ask how the folder will travel

Before `init`, ask the user this, in their language, and wait for the answer:

> "How should the other people get this folder? **GitHub** (my recommendation: real history, clean merges, a sensitive area can be kept off it entirely; needs about 15 minutes of setup), **Google Drive** or **Dropbox** (zero setup, but two people editing the same file at once produces 'conflicted copy' files and there is no history)."

Recommend GitHub every time. If they pick Drive or Dropbox, respect it: do not argue twice.

Never mix them: a git repo inside a Drive or Dropbox folder gets corrupted by the sync client. `sb.py doctor` flags both mistakes.

### Path A: GitHub (recommended)

Do each step, tell the user what it did in one line, then go to the next. Stop and explain if a step fails.

1. **GitHub CLI.** `gh auth status`. If `gh` is missing: `brew install gh`. If not logged in: ask the user to run `gh auth login` themselves (it opens the browser; you cannot type their password).
2. **A plain folder.** `pwd`. If the path contains `Library/CloudStorage`, `Dropbox`, `Google Drive`, `My Drive` or `Mobile Documents`, the workspace is inside a sync client: ask before moving it, then `mv "<path>" ~/code/<name>` and tell the user to reopen Claude there. Stop this turn after a move.
3. **Repo and ignore list.** If there is no `.git`: `git init -b main`. Make sure `.gitignore` has at least: `.env`, `.env.*`, `.DS_Store`, `*.gdoc`, `*.gsheet`, `*.gslides`, `.claude/state/`, `.claude/settings.local.json`. Set an identity if `git config user.email` is empty (ask the user for name and email).
4. **git-autosync** (it is what makes everyone's changes reach GitHub on their own, every ~10 minutes):
   ```bash
   git clone https://github.com/aguevara92/git-autosync .claude/skills/git-autosync
   rm -rf .claude/skills/git-autosync/.git
   bash .claude/skills/git-autosync/scripts/install.sh
   ```
   Then follow its `SKILL.md` steps 2 and 3 (review `git add -A -n`, run the secret scan). Do not continue while the scan prints anything.
5. **Turn team mode on:** `python3 "$CLAUDE_PROJECT_DIR/.claude/skills/shared-brain/scripts/sb.py" init --name "Full Name" --transport github`.
6. **Harden before the first push.** Ask: "Is there an area the others must never have on their computer, not even as an old version (usually finance)?" If yes, `harden <area> --yes` now. Git keeps every version it ever pushed, so hardening after the first push hides new versions but not the old ones.
7. **Private repo and first push:**
   ```bash
   git add -A && git commit -m "shared brain: first commit"
   gh repo create <name> --private --source . --push
   ```
   Always `--private`.
8. **Check:** `sb.py doctor` must print `Transport: github - OK`.
9. **Invite:** `sb.py add "Name" --role guest`. It prints the two things to do: add them as a collaborator on GitHub, and the one message to send them (a `git clone` command plus the name to answer). Hooks and git-autosync travel inside the repo, so their copy syncs on its own from the first session.

### Path B: Google Drive or Dropbox

1. The workspace folder must be inside the synced folder and must **not** contain `.git`. If it has one, ask whether to switch to GitHub instead; do not delete `.git` without a clear yes.
2. Do not install git-autosync. There is nothing for it to push to.
3. `sb.py init --name "Full Name" --transport drive` (or `dropbox`).
4. `sb.py doctor`, then `sb.py add "Name" --role guest`, share the folder in Drive or Dropbox, send the message it prints.

Changing transport later: `sb.py transport github|drive|dropbox` (admin), then redo the matching path above. `sb.py transport` with no argument shows the current one and what is wrong with it.

## Commands

All commands: `python3 "$CLAUDE_PROJECT_DIR/.claude/skills/shared-brain/scripts/sb.py" <command> ...`

| Command | Who | Does |
|---|---|---|
| `init --name "Full Name" --transport github\|drive\|dropbox` | anyone, once | Turns team mode on. The person who runs it becomes admin. Run the Setup above first. |
| `transport [github\|drive\|dropbox]` | anyone reads, admin sets | Shows or changes how the folder travels, and lists what is wrong with it. |
| `status` | anyone | Who am I, my role, open/closed areas, member list, pending machines. |
| `identify --name "Name"` | called by the hook, not by hand | Binds this machine to a pre-registered member, or files it as pending. |
| `add "Name" [--role guest]` | admin | Pre-registers a person. Prints how to share the folder and the one message to send them, for the chosen transport. |
| `role <member-id> <role>` | admin | Changes someone's role. Takes effect next session. |
| `remove <member-id>` | admin | Deactivates a member. History is kept, not deleted. |
| `log <member-id\|all> [7d\|24h\|2w] [--denied]` | admin | What that person did, or tried and was denied. |
| `areas` | anyone | Lists the business areas and the paths in each. |
| `harden <area> [--yes]` | admin | Moves an area out of the shared folder entirely (hard tier) and, on GitHub, into `.gitignore`. Warns if git history already holds it. Dry-run without `--yes`. |
| `soften <area> [--yes]` | admin | Undoes `harden`. |
| `doctor` | anyone | Signature check, sync-conflict scan (Dropbox "conflicted copy", Drive/iCloud numbered twins like `plan (1).md`), transport check, unresolved invites. |
| `sign` | admin only, on the admin's machine | Re-seals the team files. Run this after any LOCKDOWN message. |
| `verify` | anyone | Just the signature check. |

## What to do when a hook tells you something

The hooks print `SHARED-BRAIN: ...` lines. Act on them, do not improvise around them:

- **`UNKNOWN MACHINE`**: ask the user their name, in these exact words if nothing better fits: "This computer is new to the shared brain. What is your name?" Then run the `identify` command it gives you, and read its reply back to the user. Do this before anything else in the turn.
- **`SYNCING`**: a team file and its seal do not match yet, but they changed in the last 5 minutes, so Drive or Dropbox is still bringing them in. Tell the user the shared folder is still syncing and to ask again in a minute. File tools stay blocked until the pair matches, then unlock on their own; no restart, no admin needed. If it still does not match after 5 minutes it becomes a `LOCKDOWN`.
- **`LOCKDOWN`**: tell the user the team files were changed by hand and the workspace is locked until the admin signs. Do not attempt to read or fix `team/*.json` yourself. Do nothing else until the user tells you the admin has run `/shared-brain sign`.
- **`... closed to <id> (<role>)`**: tell the user the area is closed to them and why. Do not try a different tool, a different phrasing, or Bash to get at the same file. Suggest asking the admin for `/shared-brain role`.
- **`<n> pending machine(s)`** (admin only): mention it, offer to run `/shared-brain status` to see who.
- **`TRANSPORT (...)`** (admin only): say the problem in one line and offer to fix it with the matching Setup path.
- **`add "author: <id>" to the frontmatter`**: add that line to the note(s) named, then let the turn end normally.

## Rules

- Team files (`team/*.json`) are **never** edited directly, by you or by the human, admin included. Every change goes through a `/shared-brain` command. This is enforced by a hook, not just a suggestion.
- Every journal note you create while team mode is on carries `author: <member-id>` in its YAML frontmatter.
- Never suggest working around a closed area with Bash, a script, or a different tool. If the hook said no, the answer is no; say so and stop.
- Do not hand-edit `team/areas.json` to add or remove business areas. That is the admin's call, made explicitly (there is no command for it yet in v1 - tell the admin to ask for it if they want the map changed).
