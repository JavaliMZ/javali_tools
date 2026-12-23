"""Command-line dispatcher for the Javali tools."""

import argparse
import importlib


def _run_tool(module_name, args):
    module = importlib.import_module(f"{__package__}.{module_name}")
    module.run(args)


def _port(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def _threads(value):
    threads = int(value)
    if threads < 1:
        raise argparse.ArgumentTypeError("threads must be at least 1")
    return threads


def _configure_parsers(subparsers):
    """Register commands lazily so help works without optional dependencies."""
    ssl_parser = subparsers.add_parser("ssl-cert", help="Inspect SSL certificate")
    ssl_parser.add_argument("target", help="Hostname or IP")
    ssl_parser.add_argument(
        "-p", "--port", type=_port, default=443, help="Port (default: 443)"
    )
    ssl_parser.set_defaults(func=lambda args: _run_tool("ssl_cert_inspector", args))

    tls_parser = subparsers.add_parser(
        "tls-table", help="Parse tlsx JSON-lines output and print a TLS table"
    )
    tls_parser.add_argument("file", help="JSON-lines file generated with tlsx -j")
    tls_parser.set_defaults(func=lambda args: _run_tool("tls_table", args))

    ntlm_parser = subparsers.add_parser(
        "ntlm_info", help="Extract NTLM Type 2 challenge information"
    )
    ntlm_parser.add_argument("url", help="Target URL (http/https/smb/rdp/smtp)")
    ntlm_parser.set_defaults(func=lambda args: _run_tool("ntlm_info", args))

    nc_parser = subparsers.add_parser(
        "getNmapAndCensysToTable",
        help="Parse Nmap (.gnmap) or Censys (.json) files recursively",
    )
    nc_parser.add_argument(
        "--zip", action="store_true", help="Print one row per host and protocol"
    )
    nc_parser.set_defaults(
        func=lambda args: _run_tool("getNmapAndCensysToTable", args)
    )

    ip_parser = subparsers.add_parser(
        "get_ips_from_domains", help="Resolve domains to IP addresses"
    )
    ip_parser.add_argument("file", help="File containing domains (one per line)")
    ip_parser.add_argument(
        "--threads", type=_threads, default=5,
        help="Number of concurrent threads (default: 5)"
    )
    ip_parser.set_defaults(func=lambda args: _run_tool("get_ips_from_domains", args))

def main(argv=None):
    """Run the command-line interface and return a process status code."""
    parser = argparse.ArgumentParser(
        prog="javali_tools", description="Javali Offensive Toolkit"
    )
    subparsers = parser.add_subparsers(dest="command")
    _configure_parsers(subparsers)
    # Parse arguments
    args = parser.parse_args(argv)

    if not hasattr(args, "func"):
        parser.print_help()
        return 0

    # Call the selected tool with the parsed arguments
    try:
        args.func(args)
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
