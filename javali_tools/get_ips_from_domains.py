import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Tuple

from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
from rich.text import Text

from .presentation import console, safe, table


def get_ip_addresses(domain: str) -> Tuple[str, List[str]]:
    try:
        info = socket.getaddrinfo(
            domain,
            None,
            family=socket.AF_UNSPEC,
            proto=socket.IPPROTO_TCP
        )
        ip_addresses = sorted({addr[4][0] for addr in info})
        return domain, ip_addresses
    except socket.gaierror:
        return domain, []


def resolve_domains(domains: List[str], max_workers: int) -> Dict[str, List[str]]:
    if max_workers < 1:
        raise ValueError("max_workers must be at least 1")

    ip_dict: Dict[str, List[str]] = {}

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_domain = {
            executor.submit(get_ip_addresses, domain): domain
            for domain in domains
        }

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Resolving domains", total=len(domains))
            for future in as_completed(future_to_domain):
                domain = future_to_domain[future]
                try:
                    domain, ip_addresses = future.result()
                    ip_dict[domain] = ip_addresses
                except Exception as exc:
                    ip_dict[domain] = []
                    console.print(
                        Text(f"Could not resolve {domain}: {exc}", style="yellow"),
                        file=sys.stderr,
                    )
                progress.advance(task)

    return ip_dict


def pretty_print(results: Dict[str, List[str]]) -> None:
    report = table("Domain Resolution", "Domain", "Resolved addresses")
    for domain, ips in results.items():
        value = ", ".join(ips) if ips else "No address found"
        value_text = safe(value)
        if not ips:
            value_text.stylize("yellow")
        report.add_row(safe(domain), value_text)
    console.print(report)


def get_domains_from_file(file_path: str) -> List[str]:
    with open(file_path, "r", encoding="utf-8") as file:
        domains = []
        seen = set()
        for line in file:
            domain = line.split("#", 1)[0].strip()
            if domain and domain not in seen:
                domains.append(domain)
                seen.add(domain)
        return domains


def run(args) -> None:
    domains = get_domains_from_file(args.file)
    resolved_ips = resolve_domains(domains, max_workers=args.threads)
    pretty_print(resolved_ips)
