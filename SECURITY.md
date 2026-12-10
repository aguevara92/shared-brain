# shared-brain: the security model, in plain words

## What it does

- **Knows who is at the keyboard.** Each computer gets a fingerprint from its username, its name, and a hardware ID Apple burns into every Mac. The first time a new computer shows up, Claude asks "what is your name?" and remembers the answer for that machine.
- **Gives each person areas, not files.** The admin defines business areas (finance, clients, marketing, content, ops) and which areas each role can read and write. A person in an area works in it fully; a person outside it cannot touch it at all through Claude.
- **Stops Claude at the border.** Before Claude reads or edits anything, it checks whether the file belongs to an area the current person is allowed in. A closed area gets a clear "no" instead of Claude quietly working around it.
- **Writes down every change with a name.** Every edit is logged with who did it and when, so the admin can ask "what did Claudia do this week" and get a real answer.
- **Seals the rulebook.** The file that says who is admin and who can see what is signed by the admin's private key. If anyone changes it by hand, the signature breaks and the whole workspace locks until the admin re-signs it.

## What it does not do

**It does not hide files from a person who has the folder.** Whether your workspace travels through GitHub, Google Drive or Dropbox, everyone who has that folder has every file, on their own disk, whether or not Claude will open it for them. shared-brain stops *Claude* from reading a closed area. It cannot stop someone from opening the file directly in Finder, a text editor, or Terminal.

If a business area truly must not reach someone's disk, use `/shared-brain harden <area>`. That moves the area's files out of the shared folder entirely, into a private folder only the admin's Mac has. The other person's copy of the workspace never receives those files at all - not "blocked", just never sent. On GitHub, `harden` also adds the paths to `.gitignore`. One limit: git keeps every version it ever pushed. Harden a sensitive area **before the first push**; hardening later stops new versions from leaving, but anyone who already cloned can still read the old ones in the history, and `harden` warns you when that is the case.

**It identifies by machine, not by password.** There is no login. Whoever is sitting at a computer that has already been recognized is treated as that computer's person. If you leave your Mac unlocked, anyone using it is, as far as shared-brain is concerned, you.

## The seal, explained

Think of the team's rulebook - who is on the team, what role they have - as a letter in a sealed envelope. Anyone can read the letter. Nobody can change what it says without breaking the seal, and a broken seal is obvious to whoever opens the envelope next.

In practice: on the admin's Mac, `init` creates a private key that never leaves that machine (it lives in `~/.shared-brain/`, outside the synced folder, so Drive and Dropbox never touch it). Every time the admin's Mac writes to the team files, it stamps them with that key. Every Claude session, on every machine, checks the stamp before doing anything else. A file edited by hand - even a single character - fails the check. Claude will not work with a broken stamp: it prints the lockdown warning and refuses every file tool until the admin runs `/shared-brain sign` again from their own machine.

This is why encrypting the rulebook or writing it in a way that is hard to read would not have worked: Claude has to read it to enforce it, on every machine, including a guest's. If Claude can read it, so can the guest, whatever format it is in. Hiding it protects nothing. Sealing it does, because only the admin's key can produce a valid stamp.

One file is deliberately left outside the seal: `team/bindings.json`. It exists so a brand-new machine can attach itself to a name the admin already pre-registered, without needing the admin's key on that machine. This is safe because a hand-edit of `bindings.json` can only *bind a fingerprint to a name the admin already added* - it cannot create a member, cannot grant a role, and cannot touch `roles.json` or `members.json` directly. The admin's next `sign` folds it into the sealed file and clears it.

## Keeping things in sync without breaking

- Every person's activity is written to their own file, one per day. Two people never write to the same file, so Drive and Dropbox never produce a "conflicted copy".
- **Pick one way to share, and GitHub is the one we recommend.** A private GitHub repo plus [git-autosync](https://github.com/aguevara92/git-autosync) gives every change a history, merges two people's edits cleanly, and pushes on its own every ~10 minutes, so nobody has to remember to. Drive and Dropbox need no setup, but two people saving the same file at once leaves a "conflicted copy" and nothing records what changed. The setup asks which one you want and `doctor` checks it.
- Never put a real git repository inside a Drive or Dropbox synced folder. The `.git` internals get corrupted by simultaneous sync writes, and it is a matter of when, not if. If you want real version history and clean merges instead of "conflicted copy" files, host the workspace on a private GitHub repository (free, unlimited collaborators) instead of Drive or Dropbox.
- Drive and Dropbox sync a team file and its seal separately, so for a moment a guest can hold the new file with the old seal. If the files changed in the last 5 minutes, that mismatch is treated as a sync in progress: Claude still refuses file tools, but says "syncing", checks again on every request, and unlocks by itself when the pair matches. Only a mismatch older than 5 minutes is a lockdown and gets logged as tampering. A hand edit gains nothing from the window: the tools stay blocked the whole time.
- `/shared-brain doctor` finds sync-conflict files (Dropbox's "conflicted copy" and the numbered twins Drive and iCloud leave, like `plan (1).md` next to `plan.md`), invited-but-not-arrived members, and unclaimed machines, so problems surface instead of sitting quietly.

## What's next (not in v1)

- **v1.1: `age` file encryption** as a second option for a hard-tier area, alongside moving it to a private folder. Useful when the admin wants the file to still sync everywhere, just unreadable to anyone without the key.
