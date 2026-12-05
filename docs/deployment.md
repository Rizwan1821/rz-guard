# Installing and operating the local review desk

**Runtime.** Linux x86-64, CPython 3.11 or later with SQLite and Linux libseccomp2. Ubuntu/Debian: `sudo apt install python3 libseccomp2` if missing. For optional script analysis install the packages in requirements.lock inside a virtual environment and start the desk with its Python interpreter. Use a current OS with security updates. WSL2 with Ubuntu is the intended Windows route; native Windows and macOS workers are unsupported. Browser and worker can be on the same machine. Build step: `python3 -m compileall -q guard`.

**PowerShell.** Save the ZIP to Downloads and run:

```powershell
Set-Location "$HOME\Downloads"
Expand-Archive .\RZ-Guard.zip -DestinationPath .\RIZ-Guard-Release
Set-Location .\RIZ-Guard-Release\rz-guard
code .
wsl --status
wsl python3 -m unittest discover -s tests -v
wsl python3 scripts/make_demo.py
wsl python3 -m guard desk
```

If WSL is absent, use Microsoft's WSL2 Ubuntu installation instructions, restart if requested, then open the same folder again. Use the Linux filesystem for private long-lived history. For Git Bash, use WSL explicitly for the worker. A key in a URL fragment bootstraps one local tab. Copy the entire launcher URL into Chrome or Edge. Closing the terminal stops the desk. Each restart invalidates previous launch tokens. Change the port with `python3 -m guard desk --port 8881`.

**Data and backup.** Default database is ~/.local/share/rz-guard/history.sqlite3. Override with RZ_GUARD_DB or --db before the command. The process reads both environment settings listed in .env.example directly. The parent applies a private umask. Reports include paths, timestamps and archive hashes. Keep them private. Stop the server and any CLI writers, copy the file to private encrypted storage, and reopen a copy using `python3 -m guard --db PATH history` to verify recovery. To erase history, stop writers and delete only the intended DB and backups. File exports remain separate.

**Updates and rollback.** Extract a new release into a fresh directory. Back up the DB, run its tests, and scan synthetic fixtures in a separate DB. Switch to the new launcher only after checks pass. To roll back, use the previous release and, if schema changed, its matched backup.

**Operations.** The desk binds to IPv4 loopback. It is single-user and single-request, with a 10-second request timeout and an 8-second worker deadline. Use the CLI in CI. Public serving, TLS termination, team accounts and forwarded ports are outside this version. The software requires no hosting spend; electricity and storage depend on the existing computer.

**Troubleshooting.** A worker failure usually means the host lacks Linux seccomp support, libseccomp2 or sufficient memory. Check with `python3 -m guard.worker probe` (expected denied count 3). An empty report calls for checking coverage, file encoding and archive root options. A stale link requires the new full launch address. A rejected ZIP may need exact repository-relative paths and ordinary stored/deflated files. Corrupt or over-limit uploads keep the previous snapshot intact.
