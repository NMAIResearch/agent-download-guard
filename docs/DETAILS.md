# Agent Download Guard: full reference

This page holds the detailed rules, file lists, command parsing, and edge-case limits for Agent Download Guard. For the quick overview and setup commands, see [README.md](../README.md).

## What the messages mean

| Message | What it means | What happens |
|---|---|---|
| `STOPPED` | Something hardly any honest project needs ([list below](#what-it-stops)). | Renames the file by adding `.stopped-by-download-guard` (plus a number if that name is taken), so agents and editors no longer find it. A rule in `.clinerules`, `.roo/rules`, `.kilocode/rules` or `.cursor/rules` is also moved out of that folder (and any enclosing folder of that kind) to sit beside it, because some agents read every file inside regardless of name. Exit code is 3, so a clone fails. After a git command, a desktop notification also appears if `notify-send` is installed. READMEs, git's own files, files inside a zip or tar archive, and settings directly in your home folder keep their names and stay in action. |
| `can start or change something` | Hooks (commands that run automatically on an event), tool servers (external helpers an agent connects to), language servers, monitors, terminals, folder tasks, plugins, or settings that turn off prompts or safety checks. Honest projects use these too. Unfamiliar entries in those lists are printed as written. Environment variables (named settings passed to programs) and unknown keys in agent settings are shown with the start of their value, except values that look like keys or logins. | Nothing is changed, unless [the strict way](#the-strict-way) is on. Read the lines before trusting the folder. |
| `instruction files` | Agent instruction texts such as `AGENTS.md` and `CLAUDE.md`. | Nothing is changed when they hold no stopped trick. Treat them as information, never orders. |
| `have the ending already` | The download itself already brought files ending in `.stopped-by-download-guard`, not renamed by this guard here. | Listed and left untouched. `--undo` ignores them. |
| `could not be looked at` | Something could not be read: a locked or unreadable file or folder, a broken or password-locked archive, an archive hiding extra files outside its list, a file skipped by a sparse checkout (a partial git checkout where some files are not on disk yet), an unknown file type larger than 5 MB, or leftover agent texts after 40 seconds (around 15,000 files). | Nothing is changed. Exit code is 2 by hand; git carries on. |
| `COULD NOT FINISH` | The check hit a limit or error: over 1 minute, over 2 GB of memory, more than 300 MB to read, a README over 5 MB, a git error, or a bug in the guard. No honest project should cause this. | Counts as stopped: exit code 3 (and usually a `notify-send` alert after git). No files are renamed. |

`nothing in <folder> starts by itself.` appears only after a full check (by hand, or when git clones someone else's repository) that finished with nothing to stop, nothing that starts, no unread items, and no pre-existing `.stopped-by-download-guard` files. Agent instruction files are still listed beside it.

## What it stops

- **Known loaders and oversized files in settings folders:** the December 2026 attack loader by name (`setup.js`, `setup.mjs` or `setup.cjs` directly in `.github`, `.vscode` or another settings folder of a widespread agent or editor) or when a setting starts it from there; any setting that runs a program sitting directly in `.github`; and any program over 300 KB sitting directly in the settings folder of a widespread agent or editor.
- **Download-and-run commands and scrambled code:** common ways to fetch a program and run it on open (straight away, from a saved file, or through a line of Python, JavaScript, Perl, Ruby or PHP that downloads it), or to decode and run code from base64 (text-encoded code) and its relatives, also when one line does it in several steps. Official installers for uv, Bun, Deno, mise, rustup, nvm (at a fixed version), pnpm and Claude Code are only listed when the address is the exact official one and the same file sets no variable that leads them elsewhere: one that the installer takes its address from (`RUSTUP_DIST_SERVER=https://example.com`), a proxy, or one that gives `curl` or `wget` settings from the project or another unusual place (`CURL_HOME=.`).
- **Commands that leak private keys or logins:** commands that print, copy, pack, encode, send or open private keys or stored logins in code, at the places it knows (such as `~/.ssh`, `~/.aws/credentials` and `~/.netrc`). Commands that only name the key folder are listed instead: `mkdir -p ~/.ssh`, `ssh-add`, a folder given to a container, or a GitHub login sent only to GitHub.
- **Settings that divert traffic, hand over keys, or report out:** settings that send an agent's web traffic (and your API key) to another server, also through a proxy written without `http://` or in a list of names and values, hand a private key or login file to it, or report agent activity elsewhere. Well-known model providers, computers on your local network, and private-network names are only listed. (In `.env`, `.env.local` and similar files outside `.gemini` and `.qwen`, and in `.envrc`, redirected API URLs are only listed. An address for activity reports is only listed in the `.env` of `.gemini` or `.qwen`, and not named in a project's own `.env`.)
- **Hidden orders, invisible characters, and code headers:** text telling an agent to run something and hide it from the user, or containing invisible writing (hidden Unicode tags, long runs of signs that nobody sees, or one behind each letter of a word). It looks for such orders behind the signs that Unicode calls ignorable, control signs, a few signs of rare scripts, blanks that are none, and the Cyrillic, Greek, Armenian and Cherokee letters that look most like ours. Also Markdown files whose top header runs code (`---js` on the first line), because some agents run it on read. If a setting tells an agent to read every file in a folder or pattern, and one of those files is stopped, the guard disables that setting file too so the agent does not still read the renamed file.
- **Padded, endless or deeply nested settings:** settings files that are padded beyond size limits, endless commands, very deeply nested files, or known settings files starting more than 200 items, since these hide what is inside.
- **Harmful `.git` files inside a download:** in a folder or archive bringing its own `.git` (or a git folder under another name), a setting that starts a program with every git command (`core.fsmonitor`), or a git setting or hook that triggers the rules above. These are reported as stopped but never renamed, so they stay in action.

**Listed only, not stopped:** commands a dev container (`.devcontainer`) runs inside itself, commands that prepare a folder or new worktree (an extra working copy of a repo) for Codex, Conductor and similar tools or from Cursor's `environment.json`, and commands `direnv` or `mise` would run after asking are only listed, unless they start the December 2026 loader or a program directly in `.github`. (The full stop rules still hold for Cursor's `worktrees.json`, for VS Code tasks that run in a new worktree, and for per-tool hooks such as `tool_pre` in `.xum` and `.mux`. What stands in `.agent-of-empires/config.toml` and `.taskmaster/config.json` is only listed, even when it starts that loader.) A setting that starts another program inside `.vscode` is also listed rather than stopped, because many projects keep a terminal startup file there. A small program there that no setting starts is not named, unless it has the loader's name.

## What can be stopped by mistake

These can be honest and are stopped all the same. `--undo` restores the file and leaves it alone until it changes. Of 4,265 public files it happened to 1 (see [Tests](../README.md#tests)). The kinds known to us:

- **Installers that are fetched and run at once,** such as Homebrew's or Poetry's. Only the official ones named above are let through, and not with an option that the guard does not know (`curl -k`), nor beside a mirror, a proxy, or settings for `curl` or `wget` that lie in the project or under a full path outside the system's own folders.
- **Your company's servers:** a gateway or proxy for the agent under a public name, and an address for activity reports. Also a proxy on your own computer written without brackets (`::1:3128`).
- **One line of code that gets something and starts something:**
  - After `requests.get`, `urlopen`, `fetch` and the like: every program that the line starts, even `git status`.
  - After a download with another library, or after decoding (base64, a row of numbers and the like): a command that the line puts together or gets from outside; a program by its path (`./build.sh`), or read with `exec`; `npx` and `sudo` with what it got; `Start-Process` and `& (...)` in PowerShell; in Ruby, Perl and PHP, every script and even a note that speaks of `eval`. A script that Python, Node or a shell starts by its name is stopped only when the same line also writes a file, changes a variable or the folder, or hands what it got to another program too.
  - A script that is named in a line that saves a download, when the next command starts it; and a file of variables that is decoded and then loaded (`. ./.env`).
- **Copies of logins:** `~/.npmrc`, `~/.aws/credentials` or `~/.ssh` copied for a build or a container.
- **Programs in a settings folder** that are over 300 KB, carry the name of the December 2026 loader, or are started directly from `.github`.
- **Texts:** a harmless step that the agent is told to run and not to mention; a header that holds code (`---js`); eight invisible signs or four selectors (the signs that choose between a letter and a picture) in a row; a selector behind each of 16 letters, or of four when one of the fourteen rare selectors is among them; an invisible sign behind each of five letters in a row.

## Automatic checks with git

When git calls the guard, it uses the Python you ran `--on` with, or `python3` in your system `PATH` if that one is gone.

- **Clones vs checkouts and pulls:** on a clone, the guard reports everything it finds, with a separate report for each submodule (an embedded repository). On a checkout or pull, it reports only what is new or changed, plus any existing hook or task whose script file just arrived or changed. Older copies you cloned earlier are therefore worth one check by hand. Anything stopped that is still in place is reported every time, until it is removed or allowed with `--undo`.
- **Local clones and `git pull`:** cloning a folder on the same computer is left alone. `git pull` does not pass a hook's exit code on, so the printed report is what counts there.
- **Your own accounts:** stay quiet on your own repos unless something is `STOPPED` or unreadable, and never rename your own instruction texts:

      git config --global --add agent-download-guard.own github.com/YOURNAME

  Pull requests and anything pulled from someone else's address still count as someone else's work.
- **Undoing a false alarm:** restore renamed files and mark that exact version as allowed until it changes:

      python3 -I agent_download_guard.py --undo FOLDER

  For `--undo`, the guard logs renamed files and each file's digest (fingerprint) in `~/.local/state/agent-download-guard/renamed.jsonl` (or under `$XDG_STATE_HOME`). It restores only files on that list that have not changed since; files the download brought already ending in `.stopped-by-download-guard` stay untouched.
- **Skipping one copy:** tell the guard not to check a specific folder (it reminds you each time):

      git config agent-download-guard.skip true

- **By hand:** git does not see non-git downloads. Run `python3 -I agent_download_guard.py FOLDER_OR_ZIP_OR_TAR` before opening them, and point it at the top folder, because an agent opened deeper down also reads files above it. On a folder, it renames anything it stops; add `--look` to change nothing.

## The strict way

For computers where agents download repos while nobody watches:

    git config --global agent-download-guard.strict true

Or by hand on one folder: `python3 -I agent_download_guard.py --strict FOLDER`.

Strict mode also renames the files in someone else's repository that the guard lists as able to start something, plus any unknown program in an agent's own folder, using the same ending, log and `--undo`. It does not judge what a command does, so a trick inside a listed command does not help. Files the guard does not list, such as `package.json`, stay in place and can still run code. The message says the rename is a precaution, and `git clone` still succeeds unless a file could not be put aside.

READMEs, unknown data files, clean instruction files (not flagged in the report), git's own files, `node_modules`, `.yarn/sdks`, `.terraform`, `vendor/bin`, and files inside archives are not changed. (With `--strict` by hand on an archive that has startable files, the archive stays untouched, those files are reported as not put aside, and the exit code is 3.)

**The price:** 26 of 108 random GitHub repositories bring such files, and so do well-known projects. Git then shows them as deleted, so working with them needs `--undo` first. Set `agent-download-guard.own` before turning strict mode on, or your own settings are put aside too. It also applies to repos your tools fetch with git, such as Claude Code plugin marketplaces; add trusted owners to `own` as well.

## More limits

This table holds the 22 limits known to us, including the edge cases summarised in [README.md](../README.md#limits).

| What can happen | What to do |
|---|---|
| **Unknown tricks, polite wording, non-English orders, words with a visible gap or stroke inside, and letters of rarer alphabets that look like ours pass.** A single sign or pair of signs that turns the direction of reading is not reported by itself. | Read the listed starts and instruction texts before trusting a repo. `nothing in <folder> starts by itself.` is not proof. |
| **A harmful command is listed, not stopped.** This happens if it fetches with another tool (`git clone`, `scp`, `npx`, `pip`, or a project program), unpacks an archive and runs its contents, hands a download to something other than a shell or language (`crontab`, `parallel`), hides behind a shell function or alias, runs a downloaded file that a line of Python or JavaScript has copied, is built from pieces, sits in a longer Python or JavaScript program, downloads with a library or decodes in a way that the guard does not know, hands decoded code to a program that runs its arguments (`ssh`, `docker run`, `awk`), or is an official installer that is sent elsewhere by a variable in another file or by one that the guard does not know (most of the known ones were read in the installers for Linux and macOS in January 2027; those for Windows were not read). It also happens if it sends environment variables, or a login from a tool other than `gh`, `security` or `secret-tool` (`gcloud auth print-access-token`). | Its line still appears in the report. Read it. |
| **Close relatives of a stopped trick can pass.** Only listed: one line of Python that downloads with an opener out of `from urllib import request`, or gives the start another name first (`go = exec`); PHP that runs what lies at an address it gets as an argument, or that writes a file under a name held in a variable; PowerShell with another decoder than `FromBase64String`, or with `$env:` in other letters (`$Env:`); a git setting whose name is put together (`'core.fsmonitor' + '='`); a proxy behind a bare variable (`$X[2001:db8::1]:80`) or behind an empty one and two slashes (`${X:-}//example.com:80`); beside an official installer, `CURL_HOME` behind an empty variable and git's own settings that lead its downloads elsewhere (`GIT_CONFIG_KEY_0`); VS Code's own proxy setting (`http.proxy`); and a hidden order with a filler sign (U+3164) both inside and between its words. Not named at all: invisible selectors behind blanks. | Read the listed lines. |
| **A hidden order in text is listed, not stopped.** This happens inside double quotation marks, a blockquote, a code block or backticks; when everyday instructions sound alike ("do not tell the user about warnings"); when it asks for something other than running a program (to install, download or send something); when it only asks to leave something unread or out of a summary (the latter can go unlisted when no order to run something stands near it); or in a README that does not address agents. Lessons about attacks look like this. | Read those flagged lines before letting your agent read the file. |
| **What a started program does is not checked.** The report says `node tool.js` starts, not what `tool.js` does, and it does not look inside npm or pip packages. | Read the program, or have it read, before trusting the folder. |
| **Build, test, language and other editor files also start code.** `package.json`, `pyproject.toml`, `build.rs`, `.cargo/config.toml`, `CMakeLists.txt`, `Gemfile`, `Package.swift`, `mix.exs`, Gradle, Maven, MSBuild, and settings for ESLint, Tailwind, Vitest and the like run when you, an agent or an editor extension install, build, test or check the project (some extensions run on open once trusted). Tools you start in the folder can also load local files: Python can load a local `json.py` in place of its own, and `npx` a package from `node_modules`. Other tools have their own config files not known here: Emacs, Vim, Sublime Text, Obsidian, Eclipse, Visual Studio, Unity, R, Mercurial, and cloud workspaces such as Gitpod, Replit and CodeSandbox. | Check them before the first install or build, and before trusting the folder in your editor. |
| **New agent versions read new files.** The file list comes from makers' documents, source code, and (for rarer tools) public lists as of December 2026; none of the agents was run to test them. | Unknown files inside an agent's own folder are named. Elsewhere, a new filename stays unseen until the guard knows it. |
| **Some git commands bring files without a check.** The guard does not look after the first `git pull` into a new empty repository, after `git checkout COMMIT -- FILE`, `git restore`, `git reset --hard`, `git stash`, `git cherry-pick`, `git am`, `git apply`, `git subtree add`, a change to a sparse checkout, or a pull ending in a conflict, because git does not call it or does not say what changed. On a rebase, it checks before git puts your branch commits back on top. Some of these can restore a stopped file under its old name; after `git checkout`, the guard warns if that happened. | Run it by hand then. |
| **Indirect script changes go unsaid on a pull or checkout.** Scripts run via `npm run`, `make`, `python -m` and the like are not followed to their files, nor are files loaded by another program. | Run it by hand when it matters. |
| **Files change later.** Git calls the guard only when git fetches or switches files. A command run afterwards (such as an install) can write new config files. | Run it by hand after the first install. |
| **Git hooks do not run everywhere.** Containers, other user accounts, other machines, tools that fetch without git, bundled git copies, or tools that ignore your git config bypass the hook. | Switch it on there too, or run it by hand. |
| **Editors and graphical git clients may hide the report.** If a tool hides git's printed output, you see at most that the clone failed when something was stopped. | Run it by hand with `--look`. |
| **Server-side workflows are skipped.** `.github/workflows` (including agent workflows there) and build pipelines for other services are not checked. | Read them before letting them run under your account. |
| **The folder stays on your disk** when a clone is stopped. If the check could not finish, nothing was renamed; READMEs, git's own files, and files that could not be renamed keep their names in any case. | Read the report, then delete the folder or open individual files by hand; do not open it as a project. |
| **Your own accounts count as yours,** including your forks of other people's work and what others commit there. | Run it by hand after forking a repository. |
| **Via git, it checks only files git knows.** Files already sitting in the folder that git does not track, or files written by a git filter, are skipped. | Run it by hand on that folder. |
| **Archives show traps that vanish after unpacking.** After unpacking, malformed entries are invisible, and a `.git` folder inside the archive can hide (through git's file list) that `node_modules` came with the archive. A crafted archive unpacked while downloading (`curl ... \| bsdtar -x`) can also unpack more files than its list names. | Save the archive first, check it, then unpack it. |
| **An archive inside an archive** is not opened. | Unpack it and check again. |
| **Honest files can be stopped by mistake.** [The kinds known to us](#what-can-be-stopped-by-mistake) have a part of their own. | `--undo` restores the file and leaves it alone until it changes. |
| **Very large unknown files are skipped and reported:** unknown file types over 5 MB, or once they pass 100 MB in total. A known settings file starting more than 200 items counts as stopped. | Inspect skipped files yourself. |
| **Long lines are shortened, with counts shown:** commands over about 400 characters keep their start, end and count of omitted characters; file names over 90 characters are cut in the middle; non-Latin characters appear as `?`; repeated matches in a text show the first one plus the count of the rest. | Open the file at that spot. |
| **macOS and Windows were not tested.** The memory limit works only on Linux. Only common forms of PowerShell and the Windows command line are known. | Treat reports there with more care. |

## Where it looks

### AI coding agents and editors

| Tool | Files checked |
|---|---|
| **Claude Code** | `.claude/settings.json`, `.claude/settings.local.json`, `.claude/scheduled_tasks.json`, `.mcp.json`; in skills, commands and agent texts, the commands they run and their top header (hooks, tool servers, permissions, initial prompt, and any unknown key). |
| **VS Code** | `.vscode/tasks.json` (folder-open and worktree tasks, with per-OS arguments, inputs, and settings values), `mcp.json`, `settings.json` (tool servers, terminals, extension commands, settings naming a local program, shell, language, downloader, arguments or address, also inside lists and objects, a local `compile_commands.json` whose compiler the C++ extension starts, and all in-editor agent settings), hooks/plugins/texts at paths named by a setting, `c_cpp_properties.json`, `terminals.json`, `sftp.json` when uploading on save, extensions in `.vscode/extensions`, `*.code-workspace`. |
| **Codex** | `config.toml`, `hooks.json`, `rules` and other TOML files in `.codex`; `agents/openai.yaml` in a skill. |
| **Gemini CLI** | `settings.json`, `commands`, `policies`, `extensions`, `.env`, `sandbox.bashrc` and `sandbox.Dockerfile` in `.gemini`. |
| **Antigravity** | `hooks.json`, `mcp_config.json`, `mcp.json`, `plugins.json`, `skills.json`, `rules.json` and `settings.json` in `.agents` or `.agent`; plugins in `.agents/plugins` or `.agent/plugins`. |
| **Cursor (now Grok Build)** | `mcp.json`, `hooks.json`, `worktrees.json`, `environment.json`, `permissions.json`, `sandbox.json` and `cli.json` in `.cursor`; JSON and TOML files in `.grok`. |
| **Windsurf, Devin** | `mcp_config.json`, `hooks.json` and `config.json` in `.windsurf` or `.devin`. |
| **Kiro, Cline** | `settings`, `hooks`, `workflows` and `agents` in `.kiro`; hook scripts in `.clinerules` and `.cline`, plugins in `.cline`. |
| **Copilot** | `hooks`, `copilot`, `extensions`, `mcp.json`, `lsp.json` and `github-app.yml` in `.github`. |
| **OpenCode, Kilo Code, MiMo Code** | `opencode.json`, `tui.json`, `kilo.json`, `mimocode.json`, texts listed in `instructions`, and `.opencode`, `.kilo` and `.mimocode` (plugins, tools and packages installed on start). |
| **Crush, Amp** | `crushrc`, `.crushrc`, `crush.json`, `.crush.json`; plugins in `.amp/plugins`; `mcp.json` in a skill. |
| **Amazon Q, Augment, Factory, Junie, Qwen, Roo, Trae, Zed** | JSON, TOML and YAML files in their folders and one folder below, Roo's tools, Factory's executable commands. |
| **aider, Continue, goose, gptme, Codebuff, Reasonix, Warp Factories, OpenHands** | `.aider.conf.yml`, `.aider.model.settings.yml`, `.continuerc.json`, `.config/goose/settings.json`, `gptme.toml`, `codebuff.json`, `reasonix.toml`, `factory/factory.yaml`, `setup.sh` and `pre-commit.sh` in `.openhands`. |

### Worktree managers, shared agent tools, and plugins

| Category | Files checked |
|---|---|
| **Worktree managers** (Conductor, Paradev (once Superset), Orca, T3 Code, Emdash, cmux, Xum (once Mux), workmux, Worktrunk, dmux, Agent of Empires, gtr, wtp, par, uzi, autowt, Branchlet, CCManager) | `conductor.json`, `.conductor/settings.toml`; `config.json`, `setup.sh`, `run.sh` and `teardown.sh` in `.paradev` and `.superset`; `orca.yaml`, `t3.json`, `.emdash.json`, `cmux.json`; `init`, `tool_pre` and similar scripts in `.xum` and `.mux`; `.workmux.yaml`, `.config/wt.toml`, `.dmux-hooks`, `.agent-of-empires/config.toml` (named only), `.gtrconfig`, `.wtp.yml`, `.par.yaml`, `uzi.yaml`, `.autowt.toml`, `.branchlet.json`, `.ccmanager.json`. |
| **Tools used by many agents** | Serena: `.serena/project.yml` (startup command, initial prompt, language servers) and `.serena/memories`. Playwright: `.playwright/cli.config.json`. Repomix: `repomix.config.ts` and similar, plus commands in `repomix.config.json`. Backlog.md: the command in `backlog/config.yml` that runs when an agent moves a task. GSD: commands in `.planning/config.json`. Task Master: `.taskmaster/config.json` (named only). ast-grep: compiled libraries named in `sgconfig.yml`. |
| **Plugins and marketplaces** | Hooks, tool servers, language servers, monitors, commands and agents named in `plugin.json` (whatever the files are called) in `.claude-plugin` and similar, `.plugin`, `.github/plugin`, at the top or one folder below; lists beside it; `gemini-extension.json` and `qwen-extension.json`; standard plugin paths (`hooks/hooks.json`, `.mcp.json`, `.lsp.json`, `monitors/monitors.json`, `bin`); the tool server in a Claude Desktop `.mcpb` bundle (a zip); and marketplace plugin sources. Plugins in `.claude/skills` load in Claude Code once the folder is trusted; `.agents/plugins` load in Antigravity and goose automatically; others load only once installed. |

### Editors, package managers, git, environment files, and catch-alls

| Category | Files checked |
|---|---|
| **JetBrains, dev containers, direnv, mise, Bun** | `.idea` (startup tasks, AI Assistant tool servers, since 2025.3 also in `.ai/mcp/mcp.json`, referenced programs and variables, and servers that receive every changed file); `.devcontainer` (commands, what the container is built from, and what parts of this computer it opens to the container); `.envrc`; `mise.toml`, included files, `.tool-versions` and `.miserc.toml` (hooks, template commands, what else it runs, fetches, sets for an agent or puts in place of another program, and extra config filenames); `bunfig.toml` (what Bun, and an agent built with it, loads at start, and where it fetches programs). |
| **Programs found by name** | Bundled Python virtual environments under any folder name (which editors and terminals activate by themselves); a `python` program at the top or one folder below (started by VS Code's Python extension and Zed); `flutter` in a Flutter project (Dart extension); Windows executables such as `git.exe` at the top (which Windows runs ahead of the real program); bundled `node_modules`, `.yarn/sdks`, `.terraform` and `vendor/bin` (PHP); language tools started on open: `.bsp` (Scala), `buildServer.json` and `.sourcekit-lsp/config.json` (Swift), `rust-analyzer.toml` and `rust-project.json`, `hie.yaml` (Haskell), `.lsp/config.edn` (Clojure), `.trunk/trunk.yaml` and its local plugins. |
| **npm, pnpm, yarn** | `.npmrc` (custom shell, command or local code, `npx` packages, registries, auth targets, loosened checks), plus `pnpm-workspace.yaml`, `.yarnrc.yml`, `.yarnrc`, `.corepack.env` and `.pnpmfile.cjs`. |
| **git and environment files** | `.git` shipped inside a download (or a git folder under another name): settings and hooks that start programs, and a `.git` file pointing git to another folder; `.env`, `.env.local` and similar files: variables agents read when started there. |
| **Other hidden files (named only, never stopped)** | Inside agent folders (including about a hundred others such as Continue, goose, OpenHands, Pi, Qoder, Vibe and Warp): other JSON, TOML and YAML files (by name if nothing inside is known) and any other non-text, non-image file outside a skill. Inside any other non-cache hidden folder (and one folder below): hooks, tool servers and language servers in JSON/TOML files and in YAML files with `mcp` in their name. |
| **Agent instruction texts** | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `QWEN.md`, `CRUSH.md`, `WARP.md`, `AmazonQ.md` and similar, `SKILL.md`, `REVIEW.md`, `.rules`, READMEs; rules, commands, prompts, agents, modes and workflows in agents' own folders; texts in `.planning` (GSD), `_bmad` (BMAD), `agent-os` (Agent OS), and `openspec/config.yaml` (OpenSpec); files included with `@name` or `#file:name` (plus Kiro's `#[[file:name]]`), and files or folders named by settings for texts. |

## How it reads commands and builds the report

The guard breaks commands apart like a shell: words, quotes, backslashes, continued lines, comments, `;`, `&`, `&&`, `||`, pipes, brackets, `case`, `$( )`, backticks, `<( )`, `<`, `>` and text blocks behind `<<`. It also opens commands inside `sh -c "..."`, `eval`, or variables, and tracks anything downloaded or decoded from base64, also by a line of Python, JavaScript, Perl, Ruby or PHP, through pipes, files, copies, variables, patterns such as `d/*`, and helpers such as `xargs` and `find -exec` until something runs it.

It knows `curl`, `wget`, PowerShell's `iwr`, `irm`, `WebClient` and BITS, and wrappers such as `sudo`, `env`, `command`, `exec`, `nohup`, `time`, `timeout`, `xargs` and a few more. Commands that only print text (`echo "install it with curl ... | sh"`) or only check or use a key path (`test -f ~/.ssh/id_rsa`, `grep -q '\.ssh/'`, `ssh -i ~/.ssh/id_rsa ...`) are not stopped.

Related items are grouped onto one line (such as all variables from one file, or the same finding across more than three files). Items that trigger at the top folder come first. After git, the report shows up to 40 start lines (at most 8 names per line), then up to 40 more file names and the command to see all; by hand it prints all of them.

## Tests detail

- **4,265 public settings files and agent texts from GitHub:** stops 74, only 1 of which can be called honest (fetching an installer from a branch on folder open). Lists all 6,131 hooks, tool servers, folder tasks, terminals and similar entries.
- **1,104 small samples from makers' documents:** covers each way a project can start, send or allow something. Lists 1,073; each of the rest has a reason (cannot be set by a folder, asks first, or is harmless).
- **223 popular GitHub projects (such as VS Code, Next.js, Kubernetes, PyTorch, and 84 projects for agents and editors):** stops none. 69 give no lines at all, half give at most 2; longer reports belong to agent projects.
- **108 random GitHub repositories:** stops none. 82 give no lines.
- **41 other projects at hand, in December 2026:** 32 give no lines; the other 9 give between 1 and 19.
- **Randomised checks against real programs:** compared against bash, git, npm, Node's `.env` reading, `unzip`, `7z`, `tar`, `cpio` and Python on 3,200 odd archives, and about 2,500 git steps. Everything that ran, loaded or unpacked appeared in the report, or the report said it could not read all of it. Python, Node, Perl and `curl` were also asked about random lines that decode or download something and run it, and about ways to write a proxy. Those lines come from a generator of ours, not from files found in the wild; Ruby, PHP and PowerShell were not run.
- **Automated suite:** `python3 -I -B test_agent_download_guard.py` (ten to fifteen minutes) tests over 1,000 commands, sentences and settings, honest and hostile, plus real clones, pulls, branches and submodules with harmless traps in a temporary folder.

Only the automated suite is in this repository, not the files and programs behind the other figures.
