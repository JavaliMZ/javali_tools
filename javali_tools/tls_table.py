import json
import subprocess
import sys
import shutil
from pathlib import Path
from functools import wraps
from datetime import datetime
from rich.text import Text

from .presentation import console, safe, table

INSECURE_TLS = {"tls10", "tls11"}


def try_except(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception as e:
            raise RuntimeError(
                f"Error in function '{func.__name__}': {e}"
            )
    return wrapper


@try_except
def get_system_command(command_list):
    result = subprocess.run(
        command_list,
        capture_output=True,
        text=True,
        check=False,
    )

    stdout = result.stdout.strip()
    stderr = result.stderr.strip()

    if result.returncode != 0:
        detail = stderr or stdout or f"exit status {result.returncode}"
        raise RuntimeError(f"command failed: {detail.strip()}")
    return stdout, stderr


@try_except
def format_date(date_str):
    date_object = datetime.strptime(date_str, "%Y-%m-%dT%H:%M:%SZ")
    return date_object.strftime("%d%b%Y").upper()


@try_except
def run_check_tls_cert(host):
    binary_path = shutil.which("check-tls-cert")
    if binary_path is None:
        fallback = str(Path.home() / "go" / "bin" / "check-tls-cert")
        if shutil.which(fallback):
            binary_path = fallback
    if binary_path is None:
        return "check-tls-cert not found"

    command = [binary_path, "net", "-H", host]
    stdout, stderr = get_system_command(command)

    output = stdout.strip()
    if stderr:
        output = f"{output}\n{stderr}".strip()

    if not output:
        return "No output from check-tls-cert"

    output = output.replace("\n", " | ")

    return output


@try_except
def parse_line_info(parsed_data, tls_data_host, description, check_result):
    parsed_data.append([
        tls_data_host["host"],
        tls_data_host["ip"],
        tls_data_host["port"],
        tls_data_host["not_before"],
        tls_data_host["not_after"],
        description,
        check_result
    ])


@try_except
def parse_tls_data(line, log_info):
    json_data = json.loads(line)

    host = json_data["host"]
    ip = json_data["ip"]
    port = json_data["port"]

    not_before = format_date(json_data["not_before"])
    not_after = format_date(json_data["not_after"])

    versions = [v.lower() for v in json_data.get("version_enum", [])]
    insecure = sorted(set(versions) & INSECURE_TLS)

    expired = json_data.get("expired", False)

    log_info.status(f"Processing {host}:{port}")

    tls_data_host = {
        "host": host,
        "ip": ip,
        "port": port,
        "not_before": not_before,
        "not_after": not_after
    }

    check_result = run_check_tls_cert(host)

    if insecure and expired:
        description = f"Expired cert + insecure TLS: {', '.join(insecure)}"
    elif insecure:
        description = f"Insecure TLS versions: {', '.join(insecure)}"
    elif expired:
        description = "Certificate expired"
    else:
        description = "TLS versions OK"

    parsed_data = []
    parse_line_info(parsed_data, tls_data_host, description, check_result)
    return parsed_data


@try_except
def print_table(data):
    rows = [line for dataset in data for line in dataset]
    report = table(
        "TLS Certificate Inventory",
        "Host",
        "IP",
        "Port",
        "Not Before",
        "Not After",
        "TLS Status",
        "check-tls-cert",
    )
    for row in rows:
        status = str(row[5])
        status_style = (
            "green"
            if status == "TLS versions OK"
            else "red"
            if "insecure" in status.lower() or "expired" in status.lower()
            else "yellow"
        )
        report.add_row(
            safe(row[0]),
            safe(row[1]),
            safe(row[2]),
            safe(row[3]),
            safe(row[4]),
            Text(status, style=status_style),
            safe(row[6]),
        )
    console.print(report)


def run(args):
    """
    Entry point for javali_tools tls-table
    """
    json_file_path = args.file

    class Progress:
        @staticmethod
        def status(message):
            console.print(Text(message, style="dim"), file=sys.stderr)

    log_info = Progress()
    all_data = []

    with open(json_file_path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if line.strip():
                try:
                    all_data.append(parse_tls_data(line, log_info))
                except RuntimeError as exc:
                    raise RuntimeError(
                        f"Unable to parse {json_file_path} line {line_number}: {exc}"
                    ) from exc

    print_table(all_data)
