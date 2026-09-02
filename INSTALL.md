# Installing shared-brain into another Claude OS-style workspace

This is for using shared-brain outside the repo it shipped in - dropping it into a different project.

## 1. Copy the skill

Copy the whole `shared-brain` folder into the target project's `.claude/skills/`:

```bash
cp -R shared-brain "/path/to/other-project/.claude/skills/shared-brain"
```

Requires Python 3 and the `ssh-keygen` / `ioreg` / `scutil` commands (present on every Mac). No packages to install.

## 2. Wire the four hooks

In the target project's `.claude/settings.json`, add these commands to the matching hook arrays (create the arrays if they don't exist):

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [
        { "type": "command", "command": "python3 \"$CLAUDE_PROJECT_DIR/.claude/skills/shared-brain/scripts/sb.py\" hook session-start" }
      ]}
    ],
    "PreToolUse": [
      { "matcher": "Read|Edit|Write|MultiEdit|NotebookEdit|Glob|Grep|Bash",
        "hooks": [
          { "type": "command", "command": "python3 \"$CLAUDE_PROJECT_DIR/.claude/skills/shared-brain/scripts/sb.py\" hook pre-tool-use" }
        ]}
    ],
    "PostToolUse": [
      { "matcher": "Edit|Write|MultiEdit|NotebookEdit|Bash",
        "hooks": [
          { "type": "command", "command": "python3 \"$CLAUDE_PROJECT_DIR/.claude/skills/shared-brain/scripts/sb.py\" hook post-tool-use" }
        ]}
    ],
    "Stop": [
      { "hooks": [
        { "type": "command", "command": "python3 \"$CLAUDE_PROJECT_DIR/.claude/skills/shared-brain/scripts/sb.py\" hook stop" }
      ]}
    ]
  }
}
```

If the project already has hooks registered for these events (journal hooks, onboarding checks), add the shared-brain command as one more entry in the same `hooks` array - do not replace what is already there.

## 3. Turn it on

Open Claude in the project and run:

```
/shared-brain init --name "Your Full Name"
```

This creates `team/` in the project, a private key in `~/.shared-brain/` on this machine, and makes you the admin.

## 4. Define your areas (optional)

`init` copies `references/areas-default.json`, filtered to paths that exist in your project. Review `team/areas.json` and adjust it by hand once, right after `init` - after that, area edits go through the admin's Claude session, not a text editor (the file gets sealed after the first sign).

## 5. Invite someone

```
/shared-brain add "Their Name" --role guest
```

Send them the folder (Drive, Dropbox, or a private GitHub repo - see `references/security-model.md` for why git-in-a-sync-folder is a bad idea) and the one sentence the command prints. When they open Claude in that folder for the first time, it will ask their name and bind their machine automatically.
