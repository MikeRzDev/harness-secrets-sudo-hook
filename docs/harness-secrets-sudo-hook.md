# Harness Secrets Sudo Hook (`psudo`): secure sudo credential prompt for agent harnesses

Status: implemented (v1), see "Implementation decisions" at the end
Date: 2026-11-18

## 1. Purpose

Let an AI coding harness (Claude Code first) run privileged commands, on the local machine or on a host reached over SSH, without the sudo password ever being visible to the model.

The human types the password into a native dialog on the machine where the harness runs. The harness sees only the command's output and exit code.

## 2. Scope

In scope:

- Privileged commands on the local machine.
- Privileged commands on a remote host over SSH (key-based auth; see §11.6 for interactive logins).
- macOS and Linux desktops as the machine where the harness runs.
- Enforcement so the model cannot use plain `sudo` instead.

Out of scope (v1):

- Harness running on a headless machine with no display.
- Commands that need their own stdin.
- Credential caching across invocations (every invocation prompts).
- Windows.
- SSH password authentication (the tool never prompts for SSH credentials).

## 3. Security invariants

These are the requirements that matter most. Any implementation choice that breaks one is wrong.

1. **The password never enters model context.** It must not appear in tool input, tool output, stderr, the transcript, or logs.
2. **The password never appears in a command line or environment variable**, locally or remotely. It travels only over a pipe (local) or the SSH channel's stdin (remote).
3. **The password is never written to disk** and is discarded as soon as it has been handed to sudo.
4. **The privileged command can never read the password.** Its stdin is closed or empty.
5. **The human sees what they authorize.** The dialog shows the target host and the full command verbatim.
6. **Model-controlled text is data, never code.** Host names and command text shown in the dialog must be passed as arguments, not interpolated into script source.
7. **Failure is closed.** If anything in the path fails, the privileged command does not run.

## 4. Components

| Component | Role | Runs where |
|---|---|---|
| `psudo` CLI | Single entry point for privileged commands | Harness machine |
| Prompt provider | Shows the dialog, returns the password | Harness machine |
| Enforcement hook | Denies bare `sudo`, points the model to `psudo` | Harness (PreToolUse) |
| Skill (optional) | One paragraph telling the model the convention | Harness |

The hook is the control. The skill only saves a denied turn and carries no security weight.

## 5. Flow

```mermaid
sequenceDiagram
    participant M as Model
    participant H as Harness
    participant K as Hook
    participant P as psudo
    participant U as User
    participant T as Target, local or SSH host
    M->>H: Bash with bare sudo
    H->>K: PreToolUse
    K-->>H: deny, use psudo
    H-->>M: denial reason
    M->>H: Bash with psudo
    H->>K: PreToolUse
    K-->>H: allow
    H->>P: run
    P->>U: dialog showing host, user and command
    U-->>P: password or cancel
    P->>T: password over stdin
    T-->>P: command output and exit code
    P-->>M: output and exit code only
```

## 6. Contracts

### 6.1 CLI

```
psudo [-H <host>] [--] <command> [args...]
```

- Without `-H`, the target is the local machine.
- `<host>` is anything `ssh` accepts as a destination, including aliases from the user's SSH config.
- `<command> [args...]` is an argument vector, not a shell string. The target must receive exactly the same arguments. A caller who wants a pipeline passes an explicit shell, e.g. `psudo sh -c '...'`.
- stdout and stderr of the privileged command pass through unchanged.
- Local and remote targets use the same execution sequence (6.3); only the transport differs.

Exit codes:

| Code | Meaning |
|---|---|
| command's own code | The privileged command ran |
| 250 | No prompt provider available (no display) |
| 251 | User cancelled or the dialog timed out |
| 252 | sudo rejected the password or the user is not permitted |
| 255 | SSH transport or SSH authentication failure |

Every failure that originates in `psudo` writes one line to stderr prefixed with `psudo:` so the model can tell it apart from the command's own errors. These messages never include the password.

### 6.2 Prompt provider

- Input: the target host label and the command text.
- Output: the password on stdout, exit 0. Non-zero exit means cancel.
- Hidden text entry.
- Has a timeout shorter than the harness's command timeout; on expiry it behaves as cancel.
- Backends: native dialog on macOS, a standard password dialog on Linux desktops.
- Replaceable, so a different provider (for example a phone approval) can be added later without changing the CLI.
- **One definition, many backends.** Every dialog is defined once, as a backend-neutral `Dialog` in `internal/prompt/dialog.go`. That covers the sudo password, an SSH login prompt, the form that asks for a locked SSH key's passphrase with the sudo password, a secret's value, and the approval and "keep the secret?" choices.
  - A `Dialog` holds its kind, title and text, whether the answer is hidden, the buttons in order, the button Return presses, the button Escape presses (if any) and when it gives up.
  - The rules live there and only there, for example "the refusal is the default button of a choice and not its cancel button".
  - Each backend (psudo.app, osascript, zenity, kdialog, ssh-askpass) is a mapper: from the `Dialog` to its program, and from that program's output back to one `Result` (answered, refused, timed out, unavailable).
  - A test checks that the two macOS mappers carry every field of every dialog psudo shows.
  - **Long text is shortened, for every backend.** No backend scrolls a dialog's text: osascript, NSAlert, zenity and kdialog grow the window instead, so a long command used to push the password field and the buttons off the screen. A text longer than about 30 rows of 50 characters is shortened in two steps:
    - First, long lines get shorter, a row at a time, paths and other long words before prose. Each keeps its start and its end with ` … ` in between, so every line, and every statement of the dialog, stays.
    - If that is not enough (a command of many lines), the text keeps its first lines (the host and the start of the command) and its last lines (the end of the command and what the dialog asks for), with a line in between saying how many lines are not shown, that they are part of it too, and that the whole command is in the agent's tool call.
    - Hiding lines is a trade-off: the dialog no longer shows every line of a very long command. No backend can scroll, and without it the buttons were out of reach. The marker says so instead of hiding it silently.
  - **An approval shows what it approves.** The "Secret rules changed" dialog lists only the rules that are new or changed since the last approval, names the removed ones and counts the unchanged ones. psudo keeps a hash of each approved rule next to the hash of the whole set; an entry from an older psudo has only the latter, so the first dialog after an upgrade lists every rule.
  - A rule a secret dialog adds is on lines of its own (the program, then `may use … as … on …`), so a long program path cannot hide the rest of it.
- **macOS: osascript, and psudo.app for tests.** On macOS the dialogs come from `osascript`. No agent can operate an osascript dialog, because it belongs to no app.
  - For regression runs only, `make install-test-app` builds a test build (`go build -tags psudo_testapp`, with cgo for AppKit), installs it as the harness copies, and puts `/Applications/psudo.app` in place from the same build, so an agent with computer use can answer psudo's dialogs.
  - `make uninstall-test-app` removes the app and puts normal builds back. Uninstalling the last harness also removes it.
  - Only a test build has the app backend, the `--dialog` mode and the AppKit code. A normal build (`make build`, every release) is built without cgo and never asks an app anything, so a `psudo.app` that someone puts in place has no effect.
  - The app is a copy of psudo with its own bundle ID (`io.github.mikerzdev.psudo`), signed ad hoc and registered with Launch Services.
  - psudo runs `psudo.app/Contents/MacOS/psudo --dialog`, sends it the `Dialog` as JSON on stdin and reads the `Result` as JSON on stdout. The answer travels only over that pipe.
  - The helper draws an `NSAlert` with AppKit (cgo) and decides nothing itself. While a dialog is open the app has a Dock icon and becomes the active app: computer use can only be given an app of that kind.
  - A test build uses the app only while it holds the same build (the same Go build ID), so a stale copy does not answer after a rebuild. Otherwise, and when the app shows nothing (no window server), the same `Dialog` comes from osascript. The build ID check is no defence against a crafted binary; that is what keeping the app out of normal builds is for.
  - While it is installed, an agent that has been given the "psudo" app in computer use can answer psudo's dialogs, its own approval requests included. That is the point of a test run, and the reason it is not the default.

### 6.3 Execution sequence on the target

Three distinct steps, in this order:

1. **Invalidate** any cached sudo credential.
2. **Validate** using the password read from stdin, with sudo's own prompt text suppressed.
3. **Execute** the command non-interactively with stdin closed.

Why this matters:

- Without step 1, a cached credential makes sudo skip reading stdin, and the password would flow into the command as input (violates invariant 4).
- Keeping steps 2 and 3 separate lets `psudo` tell a rejected password (252) apart from a command that exits non-zero.

For remote targets, SSH runs in batch mode so it can never fall back to prompting.

### 6.4 Enforcement hook

- Event: PreToolUse, tool: Bash.
- Rule: deny when the command contains `sudo` as a standalone word anywhere, or contains `sshpass`. `psudo` itself must not match.
- Denial message, returned to the model:

  > Use `psudo <command>` (local) or `psudo -H <host> <command>` (remote). Never ask for or handle the password.

Decision matrix:

| Command | Decision |
|---|---|
| `sudo apt install x` | deny |
| `ssh host sudo systemctl restart nginx` | deny |
| `echo ... \| sudo -S ...` | deny |
| `sshpass -p ... ssh host` | deny |
| `psudo apt install x` | allow |
| `psudo -H host systemctl restart nginx` | allow |
| `psudo ls && sudo rm x` | deny |
| `cat /etc/sudoers` | allow |

**Departure: conversion instead of denial.** A harness reads a denied tool call as a stop, so the shipped hook converts every `sudo` it can convert exactly and returns the result as `updatedInput`: `sudo [-n -E -H -k -u root -p …] cmd` → `psudo cmd`; `ssh host sudo cmd` (plain words, no ssh options) → `psudo -H host cmd`; a sudo that reads stdin (a pipe, `<`) → `psudo sh -c '<pipeline>'`, unless the pipeline has `$`, `` ` `` or `~`, which would expand as root. The converted command is judged again and used only if it passes. The decision is `allow` when the session bypasses permissions and `ask` otherwise, and `additionalContext` tells the model what ran. The rows above marked deny that convert (`sudo apt install x`, `ssh host sudo …`, `psudo ls && sudo rm x`) therefore run through psudo; `sudo -S`, another user, `sudo -i`/`-s`, sudo inside `sh -c` or a script, and `sshpass` are still denied, with a message that tells the model to go on through psudo.

The hook is best effort by design. The backstop is that sudo without a terminal and without a password fails on its own, so a command that slips past the pattern still fails closed.

### 6.5 Skill (optional)

A short instruction: privileged commands go through `psudo`; never request, echo, or store a password in conversation.

## 7. Failure behaviour

| Situation | Result |
|---|---|
| User cancels the dialog | 251, command not run |
| Dialog times out | 251, command not run |
| Wrong password | 252, command not run, no automatic retry |
| No display available | 250, command not run |
| SSH unreachable or key rejected | 255, no dialog shown if detectable beforehand |
| User not in sudoers on the target | 252 |
| No sudo on the target, account not root | 252 (`NO SUDO`) |
| Account is root on the target | Runs directly, no dialog |
| Privileged command fails | Its own exit code and stderr |

No automatic retries on a wrong password, since repeated failures count against the target's lockout policy.

## 8. Known limitations

- Scripts that call `sudo` internally do not work unless the whole script is run as the `psudo` command.
- Targets configured to require a terminal for sudo are unsupported.
- The hook reads the command like the shell does, so the word as data (a heredoc written to a file, a commit message, a grep pattern) is allowed. A computed command name or an unparseable command falls back to the plain word match. See §11.10.
- One prompt per invocation can be tedious for long sessions (see open questions).

## 9. Acceptance criteria

1. With a known test password, a full run leaves no trace of it in the harness transcript, process listings on either machine, shell history, or any log file.
2. With a valid cached sudo credential on the target, a command that echoes its stdin outputs nothing.
3. A command containing quotes and script metacharacters is displayed verbatim in the dialog and does not alter the dialog's behaviour.
4. Arguments containing spaces and quotes arrive on a remote target as the same argument vector.
5. Each row in the failure table (7) produces the stated exit code, and the command does not run where stated.
6. Each row in the hook matrix (6.4) produces the stated decision.
7. The local and remote paths pass the same test suite.

## 10. Open questions

1. **Session unlock:** should there be an opt-in mode where one approval covers several commands for a short window? This trades invariant 5 for convenience.
2. **Headless harness:** which provider to add first, a remote approval channel or a documented scoped `NOPASSWD` fallback?
3. **Audit log:** should `psudo` record timestamp, host, command, and outcome locally?
4. **Other harnesses:** should the hook be specified generically so the same policy can be ported to Hermes or a custom harness?

## 11. Implementation decisions

The implementation is the Go binary in `cmd/psudo`. It differs from or extends the draft above in these places:

1. **Password cache: opt-in (departs from §2 and invariant 3 only when turned on).** Off by default, which matches the draft. With `"enabled": true` in `~/.config/harness-root-hook/config.json`, `psudo` keeps a fixed window (`ttl_seconds`, 7200), stored only in macOS Keychain or the Linux Secret Service, never in a plaintext file. While a cached password is valid, no dialog appears, so invariant 5 then rests on the harness's own approval prompt.
   - **It also weakens invariant 1.** Those stores return the password to any process running as the user: on macOS through `/usr/bin/security`, which the entry trusts, and on Linux through an unlocked Secret Service. That includes the harness's shell. The Claude Code guard denies `security` or `secret-tool` commands on `harness-root-hook` entries (§11.10). This is why the cache is off by default.
   - SSH hosts are cached the same way, one entry per account and connection: the entry is named by a hash of `ssh -G <host>`'s output (user, host name, port, proxy, known-hosts files, the rest of the configuration). Another user, another host, or a changed ssh configuration for the alias finds no entry and prompts, so a cached password never goes anywhere but the account it was typed for.
2. **A rejected cached password** clears the entry and exits 252 without re-prompting. The next invocation shows the dialog.
3. **Execution script.** Both transports run the same fixed `/bin/sh` script with the sudo path, a random marker and the argument vector as positional parameters.
   - When the account is already root (`id -u` is 0, as with `-H root@<host>` on Proxmox, which has no sudo), the script prints `<marker> root` and runs the command itself with stdin closed. No sudo runs, no dialog is shown and nothing is sent: a root login already grants root, so asking would add nothing.
   - Otherwise the script first asks sudoers which rule decides this exact command (`sudo -n -l -l -- cmd`). When that rule is NOPASSWD (`Options: !authenticate`), it prints `<marker> nopw` and runs the command with `sudo -n --`: no dialog is shown and nothing is sent. This covers an account with a NOPASSWD rule next to one that needs a password (the `sudo` group), where `sudo -v` asks for a password because of `verifypw=all`. `sudo -n` still decides, so a misread listing can only make the command fail.
   - A sudo whose listing allows the command but names no rule cannot say whether that rule needs a password. sudo-rs, the default sudo on Ubuntu 25.10 and later, prints only the command path, as does sudo 1.9.13 (Debian 12). Its `-l` asks for a password only when no rule is NOPASSWD, and its `-v` when any rule needs one. So the script asks sudo itself: when `sudo -n -- /bin/sh -c 'exit 0'` succeeds, root needs no password. That is an account with `NOPASSWD: ALL`, which is how cloud images set up their default user, often with no password at all. The script then prints `<marker> nopw` and runs the command with `sudo -n -- /bin/sh -c 'exec "$@" </dev/null' psudo cmd...`. No dialog is shown and nothing is sent. Otherwise it takes the password path.
   - Otherwise the script prints `<marker> ready`, and only then does harness-secrets-sudo-hook show the password dialog. It sends the password only after that line, and gives up after 30 seconds without it. A target that is not running the script (a forced command, an appliance shell, a login shell that is not a POSIX shell, a startup file that reads stdin) therefore never receives the password and cannot echo it into the output the model reads (invariant 1).
   - An empty password (OK on an empty field) is a password like any other. If stdin closes without a whole line (a cancelled dialog), the script exits without running anything.
   - The script reads the password line into a shell variable that is never exported and never in any process's argv. It then closes stdin (`exec </dev/null`). Each sudo that needs the password gets it through a pipe from the `printf` builtin.
   - Steps: `sudo -k`, then `sudo -S -p '' -v` (with `LC_ALL=C`, so its refusal message can be classified).
   - Before the command runs, the script prints one status line, `<marker> <status>`, where status is `ok`, `badpw`, `denied`, `authfail`, `nosudo` or `noshell`. harness-secrets-sudo-hook turns these into the explicit messages `WRONG PASSWORD`, `NOT PERMITTED`, `NO SUDO` (no sudo on the target and the account is not root) and `AUTHENTICATION FAILED`, all with exit 252.
   - When `sudo -n -v` shows the target kept the timestamp, the exact command runs with `sudo -n --`, so sudoers rules and logs see the real command.
   - Some targets don't carry the timestamp between separate sudo invocations, for example with `timestamp_timeout=0`. Before this fallback, `-v` succeeded but `sudo -n` failed with "a password is required" and exit 1. Now the command is authenticated inline with `sudo -k -S -- /bin/sh -c 'exec "$@" </dev/null' psudo cmd…`, after first checking with `sudo -l` that sudoers allows it (`noshell` otherwise).
4. **Fixed executables.** `sudo`, `ssh`, `secret-tool` and the dialog programs come from fixed system directories, never from `PATH`. The local shell gets a minimal environment, and `ssh` loses `LD_*`, `DYLD_*` and `SSH_ASKPASS*`. `HOME`, `USER` and `LOGNAME` in that environment come from the account database, not from the caller: where sudo keeps `HOME` (as on macOS), the root command would otherwise read its dotfiles from a folder the caller chose, which the dialog does not show.
   - The same holds for every program harness-secrets-sudo-hook runs for itself: `security`, `secret-tool`, `launchctl` and the dialog programs. macOS's `security` finds the keychain through `HOME`. Started with a `HOME` the caller chose (`HOME=/elsewhere psudo …`), it finds no keychain, and macOS then offers the user a **Reset To Defaults** of the default keychain. These programs also lose `CFFIXED_USER_HOME`, `LD_*` and `DYLD_*`. On Linux they use the user's standard session bus (`/run/user/<uid>/bus`) when it exists, not the address in `DBUS_SESSION_BUS_ADDRESS`, so a caller cannot have harness-secrets-sudo-hook store a value in, or read approvals from, a secret service of its own.
5. **Host validation.** Hosts that are empty, start with `-` or contain whitespace, control characters, or invisible or direction-changing characters exit 2, and `ssh` always gets `--` before the host. In the command shown in the dialog, such characters appear as `\u{…}` escapes; newlines and tabs stay as they are.
6. **Pre-flight.** `ssh -T -o BatchMode=yes -- host true` runs before the dialog (with `-v -E <private log>` when locked keys can be detected, see below), so an unreachable host exits 255 without asking for a sudo password.
   - **Interactive SSH login (departs from §2, "SSH password authentication").** When the key-only pre-flight fails, harness-secrets-sudo-hook logs in itself: `ssh -o ControlMaster=yes -o ControlPath=<dir>/%C -o ControlPersist=1800 -o NumberOfPasswordPrompts=1 -- host true`, with `SSH_ASKPASS` set to harness-secrets-sudo-hook and `SSH_ASKPASS_REQUIRE=force`.
   - In that mode (`PSUDO_SSH_ASKPASS_HOST` set), harness-secrets-sudo-hook shows each of ssh's prompts in an "SSH login" dialog with the host, and writes the answer to ssh's pipe. Confirmation prompts, such as an unknown host key, are refused.
   - The command itself still runs with `BatchMode=yes` over that connection (`ControlMaster=no`), so the sudo password's path is unchanged. Before anything else, harness-secrets-sudo-hook checks `ssh -O check` for a connection it already keeps, which is how a TOTP host prompts once per 30 idle minutes and not on every command.
   - `<dir>` is `/tmp/psudo-<uid>` (Linux: `$XDG_RUNTIME_DIR/psudo`), mode 0700 and owned by the user, or sharing is off. `--ssh-logout` closes every kept connection.
   - This works for any login method ssh can prompt for (password, keyboard-interactive codes, key passphrases), without per-host configuration.
   - **Locked keys are detected before any dialog.** When harness-secrets-sudo-hook can log in itself and `ssh -V` reports OpenSSH 8.4 or later, the pre-flight runs with `-v -E <dir>/keylog-<random>` (`ssh -T -o BatchMode=yes -o ConnectTimeout=15 -v -E <log> -- host true`). `-E` sends ssh's own log to that private file. stderr still carries the server's login banner, which could fake a log line, while ssh's log escapes what the server sends. 8.4 is the first OpenSSH that puts `(user@host) ` before every prompt the server sends, so a server cannot send a prompt that reads like ssh's own `Enter passphrase for key …`. With an older ssh, nothing is detected, and each of ssh's prompts gets its own SSH login dialog. The log names each key the server would accept: `debug1: Server accepts key: <file> <type> <fingerprint> [explicit] [agent]`. In BatchMode, ssh gives up a key it cannot decrypt without asking, so the pre-flight fails. `lockedKeys` (`internal/runner/keys.go`) keeps the accepted keys that need a passphrase:
     - the line does not end in `agent` (ssh-agent holds the key) or `token` (PKCS#11);
     - the file is an absolute path to a regular file (opened with `O_NONBLOCK`, so a FIFO or device cannot hold psudo up) and is encrypted: an OpenSSH key whose cipher is not `none`, or a PEM key marked `ENCRYPTED`.
     A key the server refuses, a key without a passphrase or one that ssh-agent holds needs no passphrase, and none is asked. At most three keys are taken.
   - For those keys, harness-secrets-sudo-hook shows **one form** before it logs in: a hidden field per key (`Passphrase of SSH key ~/.ssh/id_ed25519`) and, for a sudo command, the sudo password (`Sudo password of <user> on <host>`). The sudo field is left out when no sudo password will be needed: the account is `root`, or a cached password for that account is still fresh. `--secret … -H` asks for the passphrase alone, titled **SSH login**. The form is a `Dialog` of kind `form`: psudo.app and an `NSAlert` drawn by `osascript -l JavaScript` on macOS, `zenity --forms` on Linux. Where no program draws a form (kdialog, ssh-askpass), each field gets a dialog of its own, in order.
   - Each passphrase is checked first with `ssh-keygen -y -f <file>`, which reads it from stdin in a session of its own (no terminal, no `DISPLAY`, `SSH_ASKPASS_REQUIRE=never`). A wrong one exits 255 with `WRONG PASSPHRASE` before the login. A cancelled form exits 255 too, like a cancelled SSH login dialog.
   - The passphrase reaches ssh through askpass, never through arguments, the environment or a file. For the login, the runner listens on a Unix socket `<dir>/k-<first 32 hex characters of the one-time token>` (mode 0600, in the 0700 control directory). When ssh asks `Enter passphrase for key '<file>':` (it cuts the name at 100 bytes), harness-secrets-sudo-hook's askpass mode, authorized by the token file as before, sends that prompt over the socket. The runner answers with that key's passphrase once, then forgets it. Any other prompt gets its own **SSH login** dialog, as before. The socket is removed and the passphrases are zeroed when the login ends.
   - The sudo password from the form is used like one typed in the sudo dialog. It is sent only after the script reports `ready`, it is discarded when the target needs none (`nopw`, `root`), and it replaces a cached one once sudo accepts it.
   - **`psudo --ssh-add [-t seconds] <key file>`** (`internal/runner/sshadd.go`, `agent.go`) covers plain `ssh`, `scp`, `rsync` and `git`, which psudo's own connection does not serve. It loads the key into the login session's ssh-agent for a limited time:
     - The default is the password cache's `ttl_seconds`, or 3600 when caching is off; the allowed range is 1 second to 24 hours. The key is always added with a lifetime constraint, so it never stays in the agent for good.
     - The key file is read once (a regular file, opened with `O_NONBLOCK`, at most 1 MiB) and parsed by psudo (`golang.org/x/crypto/ssh`). A key without a passphrase is added with no dialog. For a locked key, a dialog titled **SSH key** names the file, the account, the agent and the lifetime. psudo decrypts the key with the passphrase itself: a wrong one exits 252 (`WRONG PASSPHRASE`), a cancel 251, no dialog 250. Key types x/crypto cannot load (such as FIDO `sk-` keys) are refused with a pointer to `ssh-add` in a terminal.
     - **Only the session's agent, over a connection proven to end at it.** `SSH_AUTH_SOCK` comes from the caller and is not trusted. A program there would receive the decrypted private key, while a real ssh-agent only signs with a key and never returns it. A check on a path followed by `ssh-add` reconnecting to that path can be raced, because the account owns the socket's directory. Checking which process answers on a socket the caller names can be fooled too: a process can create the listening socket, keep a child to accept on it, and then exec the real `ssh-agent`. So psudo uses only what launchd vouches for, on macOS:
       - `launchctl print gui/<uid>/com.openssh.ssh-agent` must report the job defined by `/System/Library/LaunchAgents/com.openssh.ssh-agent.plist` (protected by System Integrity Protection) running `/usr/bin/ssh-agent`, and names its `Listeners` socket. Only top-level lines of that output count.
       - psudo connects to that socket and sends one request (list keys), so launchd has started the agent and its process answers on this connection.
       - The process at the other end of this connection (`LOCAL_PEERPID`) must be the job's process as launchd reports it after that request. Its executable, as the kernel records it (`proc_pidpath` through the `proc_info` system call, which renaming a process cannot change), must be `/usr/bin/ssh-agent`. A socket file replaced by another program fails this: the job's process does not answer on it. A platform binary under System Integrity Protection ignores `DYLD_*` and cannot be debugged by the user, so code cannot be injected into it.
       - The key is then added (`SSH_AGENTC_ADD_ID_CONSTRAINED` with a lifetime) over that same connection, by psudo (`golang.org/x/crypto/ssh/agent`). Nothing reconnects by path, and no other program gets the passphrase or the key.
       - When `SSH_AUTH_SOCK` names another socket, psudo says so, since commands run with it will not see the key.
     - Elsewhere (Linux), `--ssh-add` refuses for now. A socket's peer there is whoever called `listen()`. An agent can be started under a debugger or with `LD_PRELOAD` before it makes itself non-dumpable, and its environment and memory maps are then unreadable to check. So psudo cannot tell the session's agent from one another program started.
     - It replaces feeding the passphrase to `ssh-add` through `--secret` and an `SSH_ASKPASS` script. After a wrong passphrase, `ssh-add` asks its askpass program again without end, which hung a harness session with no dialog and no output.
     - `keyToolEnv` gives `ssh-keygen` (the `-H` form's passphrase check) a fixed environment: `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, the account's own `HOME`, `USER` and `LOGNAME`, `SSH_ASKPASS_REQUIRE=never`, `LANG` and `LC_*`.
7. **Dialog timeout.** 90 seconds, below Claude Code's 120-second default command timeout.
8. **Codex** gets `psudo` through its SessionStart context instead of a deny hook, matching the previous Codex integration, which installed no permission hooks.
9. **Exit code 2** is used for usage errors, which the draft did not cover. Exit 250 also covers an invalid cache config file or an unavailable credential store (fail closed).
10. **The hook parses the command (refines §6.4).** Matching the word anywhere denied ordinary work: heredocs written to files, commit messages, grep patterns. The hook now tokenizes the command like a POSIX shell: quotes, escapes, comments, heredocs, `$(…)`, backticks and redirections.
    - It denies when `sudo` or `sshpass` is the program a simple command runs. That holds after assignments, reserved words such as `if`, `then`, `do` and `!`, and wrappers such as `env`, `xargs`, `nohup`, `time`, `exec` and `timeout`.
    - It also judges the code that `sh`, `bash`, `zsh`, `ssh`, `eval` or `su` run, the same way as the command itself: their code arguments, their heredocs and here-strings, data piped into them, and command substitutions. Unquoted heredoc bodies count too. So `ssh h 'sudo id'` is denied and `ssh h 'readlink -f /usr/bin/sudo'` is allowed.
    - Interpreters (python, perl, ruby, node, awk, osascript and others) count as code carriers too.
    - **Commands after the last shell or ssh in a pipe are not matched as text.** Data piped into a shell or ssh is matched as text, but these commands only read its output (`ssh h 'cat /etc/sudoers.d/x' | grep sudo`).
    - **In the arguments of any other program, the word is denied only where it is written as something to run.** That means a command line (`tmux new 'sudo id'`, `'!sudo id'`, `LESSOPEN='|sudo id %s'`) or a value that sets the program (`SUDO=sudo`, `--compress-program=/usr/bin/sudo`, `core.pager=sudo`).
    - **A word that only names sudo is data for the known data programs.** Examples are a file, a package or part of a longer name: `readlink -f /usr/bin/sudo`, `dpkg-query -W sudo sudo-rs`, `apt-cache policy sudo`, `find / -name sudo`, `gh api …/sudo-rs/…`. Part of a longer name (`my-sudo-notes`) is data for any program.
    - **A data program's option that takes a program is judged as a program.** These are `rg --pre`, `rg --hostname-bin`, `ag`/`ack --pager`, `sort --compress-program`, `man -P`/`--pager`/`-H`, and git's `-x`/`--exec`/`--extcmd`, `-u`/`--upload-pack`, `--receive-pack`, `-O`, `--sendmail-cmd`, `--smtp-server`, the `filter-branch` filters, `--httpd` and `--browser` (also after gh's `--`). A value naming sudo is denied, whether it is the next word or attached to a short option (`git grep -Osudo`). getopt_long and git accept abbreviations, so any prefix of a listed long option counts (`sort --compress sudo`). Every listed letter of a short-option cluster counts too (`man -aP sudo`, `git difftool -uxsudo`). `git bisect run` and `git submodule foreach` run the words after them, so they are strict.
    - **Data programs that can make a link to sudo deny a word naming it.** These are `ln` (strict), `cp` (`cp -s`/`cp -l`, so any copy of sudo is denied), and `update-alternatives` with any option other than a read (`--display`, `--query`, `--list`, `--get-selections`). A user-writable `--altdir` makes `--install` work without root.
    - **A program taken from data is the exception.** `find … -exec {} …` runs the files find finds. It is denied unless the tests before that `-exec` include a `-name`/`-iname` and every such pattern rules out sudo. The tests must be joined only by "and" (no `!`, `-not`, `-o`, `,` or parentheses), and no pattern may use a bracket class: Go's matcher reads `[!…]` and `[[:alpha:]]` differently from find. `xargs`/`parallel` with any replacement option (`-I`, `-J`, `-i`, `--replace` or an abbreviation of it, also inside a cluster such as `-0I%`) or braces in the program word may run their input, so what is piped into them is matched as text, like data piped into a shell. A computed program in ssh's remote code is denied when that code mentions sudo (`ssh h 'S=$(which sudo); $S id'`).
    - **An unknown program with a later word that names sudo is denied** (`noglob sudo id`, `mytool -x sudo id`, `docker exec c sudo id`). The word may be sudo by name, by path or as a pattern that matches it, since such a program may run any of its words.
    - **Where a bare name becomes a program, every word is still matched as text.** That covers git config and git -c, gh alias, gh config and gh extensions, ln, and a program merely named psudo.
    - **Text-only arguments.** echo, printf, grep, the message of git commit -m, and the arguments of gh's own commands (titles, bodies, API paths) are text.
    - **sudo-rs and sudo-ws are sudo.** Ubuntu 25.10 and later install them next to sudo, so as the program they are denied like sudo.
    - `psudo`'s own arguments are trusted only when the command word resolves to the installed binary. A program merely named `psudo` is judged like any other.
    - A computed program name (`$cmd`) or a command it cannot parse falls back to the plain word match, so failure still denies.
    - The project's own name, `harness-secrets-sudo-hook`, holds the word between dashes. The plain word match skips exactly that name, so a path into a checkout (`cd …/harness-secrets-sudo-hook`), `git clone` and `go install` of the repository are allowed. A command word called `sudo` is denied wherever it lives, also in a folder of that name.
    - It also denies `security` or `secret-tool` commands that name a `harness-root-hook` entry (§11.1), or that print a secret from any entry (see [secrets.md](secrets.md) §7.1). This holds behind a wrapper and its values (`timeout 5 security …`) and for the command given to harness-secrets-sudo-hook itself.
    - It remains best effort: §6.4's backstop still applies.

Additional limitations:

- The remote login shell must be POSIX-compatible (sh, bash, dash, zsh, ksh). Its startup files run with the SSH channel's stdin, but harness-secrets-sudo-hook writes nothing to it until the script has reported `ready`, so they cannot pick up the password by accident. A startup file changed on purpose to imitate the script still can; see the last point.
- On a target that keeps no sudo timestamp, the command runs through `/bin/sh` under sudo. sudoers must allow `/bin/sh` there, and sudo's logs show the shell wrapper.
- Commands that need a terminal (for example a tool that reads a secret with the echo off) or their own stdin cannot run through `psudo`.
- `psudo` accepts no sudo options. Use `psudo runuser -u <user> -- …` or `psudo sh -c '…'`.
- A model that can write the user's files can tamper with the installed binary (and with both copies of psudo, when the test app is installed), or with the remote user's shell startup files. harness-secrets-sudo-hook keeps the password out of the model's context and off command lines. It is not a defence against a hostile process running as the same user.
