---
description: Place or drop CommonRig capture rows held on this machine, the messages it could not place with confidence
allowed-tools: Bash
---
Held rows are words your helper kept on this machine because it could not tell which of your workspaces they belong to, or the workspace they belong to is not ticked in its capture reach. They are never sent until you place them, and stay on this machine until you place or drop them.

With no arguments, run this and report the output. It counts what is held by reason, age, who said it, folder and session, never the words, so nothing held reaches this session:

`CLAUDE_PLUGIN_DATA="${CLAUDE_PLUGIN_DATA}" node "${CLAUDE_PLUGIN_ROOT}/helper/helper.mjs" place list --summary`

`place list` alone prints a line for each row, with its id. Then tell the person they can read the words in their own terminal (not here) with `node "<plugin folder>/helper/helper.mjs" place show`, where each line also says which word held the message, and what they can do about them:

- `/commonrig:place <id> <workspace>` sends one row there, and `/commonrig:place <id> drop` deletes it.
- `/commonrig:place message <id> <workspace>` (or `drop`) does every row of the message that row is in. `--check` says what it would do and does nothing.
- `/commonrig:place session <session id> <workspace>` (or `drop`) says what it would do to all that is held from that session, and gives a `--yes=<code>` that does just that.

A message or session sent so leaves held each row that may name another workspace, or that this machine can't say was typed for the one named: the person reads those and places them by their own ids. A dropped row is gone for good, so drop only on the person's own word.

With arguments ($ARGUMENTS), run this and report the output:

`CLAUDE_PLUGIN_DATA="${CLAUDE_PLUGIN_DATA}" node "${CLAUDE_PLUGIN_ROOT}/helper/helper.mjs" place $ARGUMENTS`
