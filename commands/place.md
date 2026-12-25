---
description: Place or drop CommonRig capture rows held on this machine, the messages it could not place with confidence
allowed-tools: Bash
---
Held rows are words your helper kept on this machine because it could not tell which of your workspaces they belong to, or the workspace they belong to is not ticked in its capture reach. They are never sent until you place them, and stay on this machine until you place or drop them.

With no arguments, run this and report the output. It lists numbers, reasons and sizes only, never the words, so nothing held reaches this session:

`CLAUDE_PLUGIN_DATA="${CLAUDE_PLUGIN_DATA}" node "${CLAUDE_PLUGIN_ROOT}/helper/helper.mjs" place list`

Then tell the person they can read the words in their own terminal (not here) with `node "<plugin folder>/helper/helper.mjs" place show`, where each line also says which word held the message, and place one with `/commonrig:place <number> <workspace>` or drop it with `/commonrig:place <number> drop`.

With arguments ($ARGUMENTS), run this and report the output:

`CLAUDE_PLUGIN_DATA="${CLAUDE_PLUGIN_DATA}" node "${CLAUDE_PLUGIN_ROOT}/helper/helper.mjs" place $ARGUMENTS`
