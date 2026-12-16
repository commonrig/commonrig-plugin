---
description: Send this machine's quota numbers to your CommonRig quota page now, and print the status line setting that keeps them fresh
argument-hint: "[--now]"
allowed-tools: Bash
---
Run this and report the output. It posts numbers only (used percent, reset time, credit left), and the server drops them unless the person switched on 'Show my quota' on their quota page. Never a key, token or prompt:

`CLAUDE_PLUGIN_DATA="${CLAUDE_PLUGIN_DATA}" node "${CLAUDE_PLUGIN_ROOT}/helper/helper.mjs" quota $ARGUMENTS`

Then run this and give the person its output word for word. It prints the status line setting for this Claude Code profile. The setting runs `statusline.mjs` in this profile's plugin data folder, beside the sign-in: a status line runs without the plugin's settings, and that file sets the folder and runs the plugin's current version, so the line keeps working after a plugin update. The person adds it to `settings.json` in this profile's config folder (`~/.claude`, or where `CLAUDE_CONFIG_DIR` points), merging it in if a `statusLine` is already there. It writes Claude's latest 5-hour and 7-day numbers to a local file and posts them at most every 5 minutes:

`CLAUDE_PLUGIN_DATA="${CLAUDE_PLUGIN_DATA}" node "${CLAUDE_PLUGIN_ROOT}/helper/helper.mjs" quota --line`
