<!-- status: done -->
## WEB-BAS-01 · Linux command-line fundamentals {#web-bas-01}


> **Level** Beginner · **Prereqs** none · **Goal** drive a shell well enough to run, chain and filter every other tool in this book. *Source: TryHackMe — commandlinefun.*

### At a glance
**Definition:** Bash is an `sh`-compatible shell — you type commands, it runs them. It borrows features from KornShell (`ksh`) and C shell (`csh`).
**Think of it like:** the dashboard every pentest tool is wired into. Scanners, fuzzers and shells all print to it, read from it, and get chained together through it.
**Maps to:** environment variables = your session's scratch memory · pipes & redirection = plumbing output between tools · grep/awk/sed = sift the noise · jobs & processes = run things in the background and kill them.

### Environment variables — session scratch memory
A new terminal starts a Bash process with its own environment variables (global settings any launched program inherits). Read one with `echo $NAME`.

~~~~bash
echo $PATH          # colon-separated dirs Bash searches for commands
echo $USER          # current username
echo $PWD           # present working directory
echo $HOME          # home directory
env                 # list every environment variable
~~~~

**Set your own** — handy so you don't retype a target IP:

~~~~bash
b=10.11.1.220       # set in THIS shell only
export b=10.11.1.220 # export = available to child processes too
ping -c 2 $b
echo $$             # PID of the current shell (prove which shell you're in)
~~~~

> **Why it matters:** `export target=10.10.10.5` once, then reuse `$target` across every tool for the rest of the engagement. A plain `var=` (no `export`) dies when you spawn a sub-shell; an exported one survives into it.

### Piping and redirection — the plumbing
- **`>`** send output to a **new** file (overwrites).
- **`>>`** **append** to an existing file.
- **`2>`** redirect errors (stderr) instead of normal output.
- **`<`** feed a file in as input.
- **`|`** **pipe** — send one command's output straight into the next.

~~~~bash
nmap -p- 10.10.10.5 > scan.txt        # save scan to a new file
echo "note" >> scan.txt               # add a line
cat scan.txt | grep open              # keep only the "open" lines
command 2> errors.txt                 # stash error messages
~~~~

### Text processing — sift the noise
Tool output is huge; these cut it to what matters.

~~~~bash
grep "admin" users.txt        # lines containing admin
grep -i -r "password" .       # case-insensitive, recurse directories
awk '{print $1}' access.log   # print the 1st whitespace field of each line
awk -F: '{print $1}' /etc/passwd   # use : as field separator → usernames
sed 's/foo/bar/g' file        # stream-edit: replace foo with bar everywhere
sort ips.txt | uniq -c        # count unique lines
wc -l results.txt             # count lines
~~~~

> **AWK** is a small programming language for text — it splits each line into fields and lets you print or test them. **sed** is a stream editor — great for find-and-replace across a stream without opening an editor.

### Jobs & processes — background and kill
- **`Ctrl-Z`** suspend the current job · **`bg`** resume it in the background · **`fg`** bring it back to the foreground · **`jobs`** list background jobs.
- **`&`** start a command already backgrounded.
- **`Ctrl-C`** terminate a running foreground process.
- **`ps`** list processes (each has a **PID**) · **`kill <PID>`** stop one · **`kill -9 <PID>`** force-stop.

~~~~bash
ping -c 100 10.10.10.5 &   # run in background, keep your prompt
jobs                        # see it listed
fg %1                       # pull job 1 back to the foreground
ps aux | grep nmap          # find a process's PID
kill 4242                   # ask it to stop (SIGTERM)
~~~~

### man — the built-in manual
`man <command>` opens the manual page for any command (e.g. `man nc`). It's the fastest way to confirm a flag before you run something destructive.

### Common mistakes
- Using `>` when you meant `>>` — silently **overwrites** your saved output.
- Forgetting `export`, then wondering why a sub-shell or script can't see your variable.
- Killing the wrong PID — always `ps ... | grep` first to confirm.

### Where this leads
Everything in [WEB-BAS-02 Netcat](#web-bas-02) and the labs chains through these pipes and redirects. The recon in [WEB-MTH-04](#web-mth-04) is mostly `grep`/`awk` over tool output.
