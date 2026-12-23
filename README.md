# javali_tools

Small command-line utilities for authorized security assessment and network
reconnaissance. Each subcommand is independent; the dispatcher only imports a
tool after that subcommand has been selected.

## Installation with pipx

The supported end-user installation method is `pipx`. Python 3.9 or newer is
required; pipx creates an isolated environment and installs the declared
runtime dependencies automatically.

```bash
pipx install git+https://github.com/JavaliMZ/javali_tools.git
```

After installation, run:

```bash
javali_tools --help
```

### Why `build-system` is present

The `[build-system]` section in `pyproject.toml` makes the source-installation
workflow used by pipx explicit and reliable. pipx asks the project to build a
wheel in an isolated environment; this section selects the standard setuptools
build backend and declares the build-time dependency needed to run it:

```toml
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"
```

This is separate from the application’s runtime dependencies. End users do not
need to install setuptools or Poetry themselves, and the project does not use
Poetry.

The `[project.scripts]` section defines the `javali_tools` executable that pipx
places on the user’s `PATH`.

All subcommands use a shared Rich-based terminal interface with styled panels,
tables, progress indicators, and readable status messages.

## Commands

Run `javali_tools --help` for the complete list. The command names below are
kept compatible with the existing release:

### `ssl-cert HOST [-p PORT]`

Fetches and displays the peer certificate, validity, SANs, key information,
and SHA-1/SHA-256 fingerprints. If normal certificate validation fails, it
retries without trust validation and clearly reports that fallback.

### `tls-table FILE`

Reads one JSON object per line from `tlsx -j`, reports certificate dates and
insecure TLS versions, and optionally runs `check-tls-cert` when that binary is
available on `PATH` or at `~/go/bin/check-tls-cert`.

### `ntlm_info URL`

Requests an NTLM Type 2 challenge over `http`, `https`, `smb`, `rdp`, or
`smtp`, then extracts target-information AV pairs and the advertised OS
version. Network access is required and TLS certificate verification is
intentionally disabled for the probe protocols.

### `getNmapAndCensysToTable [--zip]`

Recursively scans the current directory for `.gnmap` and Censys JSON files.
The normal output contains service details; `--zip` groups open ports by host
and transport protocol.

### `get_ips_from_domains FILE [--threads N]`

Resolves one domain per line using concurrent DNS lookups. Blank lines,
comments beginning with `#`, and duplicate domains are ignored.

### Standalone `.DS_Store` parser

The parser is intentionally not registered as a top-level CLI command yet:

```bash
python -m javali_tools.parse_local_ds_store --file /path/to/.DS_Store
```

It extracts filenames from local binary Finder metadata without opening a
network connection.

## Development checks

These checks are for repository maintainers and are not required for a normal
pipx installation:

```bash
python -m compileall -q javali_tools
python -m unittest discover -s tests -v
python -m build
```

The network-facing tools should only be used against systems for which you
have explicit authorization.
