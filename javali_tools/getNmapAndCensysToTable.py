import re
import json
from pathlib import Path

from rich.text import Text

from .presentation import console, safe, table


class NmapParser:
    def __init__(self, file_path):
        self.file_path = Path(file_path)
        self.data = []
        self.cve_pattern = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)

    def parse_file(self):
        with self.file_path.open("r", encoding="utf-8", errors="replace") as file:
            for line in file:
                if self.is_relevant_info_from_line(line):
                    self.parse_line(line)
        return self.data

    @staticmethod
    def is_relevant_info_from_line(line):
        return not line.lstrip().startswith("#")

    def parse_line(self, line):
        ip, ports = self.extract_ip_and_ports(line)
        if not ports:
            return
        self.data.extend(self.port_details(ip, ports))

    @staticmethod
    def extract_ip_and_ports(line):
        parts = line.split()
        if len(parts) < 2 or not parts[0].startswith("Host:"):
            return None, []

        ip = parts[1]

        if "Ports:" not in line:
            return ip, []

        ports_info = line.split("Ports:", 1)[1].strip()
        ports = ports_info.split(",")

        return ip, ports

    def port_details(self, ip, ports):
        data = []
        for port_info in ports:
            port_details = port_info.split("/")

            if len(port_details) >= 7:
                port, state, protocol, _, service, _, info = port_details[:7]

                cves = self.cve_pattern.findall(info)
                cve_string = ", ".join(cves) if cves else "N/A"

                data.append({
                    "IP": ip,
                    "Port": port,
                    "Protocol": protocol.lower(),
                    "State": state.lower(),
                    "Service": service.lower(),
                    "Info": info,
                    "CVEs": cve_string
                })

        return data


class CensysParser:
    def __init__(self, file_path):
        self.file_path = Path(file_path)
        self.data = []

    def parse_file(self):
        with self.file_path.open("r", encoding="utf-8") as file:
            json_data = json.load(file)

        if not isinstance(json_data, list):
            raise ValueError(f"Censys file must contain a JSON array: {self.file_path}")

        for entry in json_data:
            if not isinstance(entry, dict):
                raise ValueError(f"Censys entry must be an object: {self.file_path}")
            ip = entry.get("ip", "N/A")
            services = entry.get("services", [])
            if not isinstance(services, list):
                raise ValueError(
                    f"Censys services must be an array: {self.file_path}"
                )

            for service in services:
                if not isinstance(service, dict):
                    raise ValueError(f"Censys service must be an object: {self.file_path}")
                port = service.get("port", "N/A")
                protocol = str(service.get("transport_protocol", "N/A"))
                extended_service_name = service.get("extended_service_name", "N/A")

                self.data.append({
                    "IP": ip,
                    "Port": port,
                    "Protocol": protocol.lower(),
                    "State": "open",
                    "Service": str(extended_service_name).lower(),
                    "Info": "",
                    "CVEs": "N/A"
                })

        return self.data


class ReportGenerator:
    def __init__(self, all_data, zip_output):
        self.all_data = all_data
        self.zip_output = zip_output

    def print_table(self):
        if self.zip_output:
            self.print_zip_table()
        else:
            self.print_detailed_table()

    def print_detailed_table(self):
        has_cves = any(
            entry.get("CVEs") != "N/A" for entry in self.all_data
        )

        report = table("Network Service Inventory", "IP", "Port", "Protocol", "State", "Service", "Info")
        if has_cves:
            report.add_column("CVEs")

        for line in self.all_data:
            state_style = "green" if line["State"] == "open" else "yellow"
            row = [
                safe(line["IP"]),
                safe(line["Port"]),
                safe(line["Protocol"].upper()),
                Text(str(line["State"]), style=state_style),
                safe(line["Service"]),
                safe(line["Info"] or "—"),
            ]
            if has_cves:
                row.append(safe(line["CVEs"]))
            report.add_row(*row)
        console.print(report)

    def print_zip_table(self):
        ip_data = {}

        for entry in self.all_data:
            if entry.get("State") != "open":
                continue

            ip = entry["IP"]
            port = entry["Port"]
            protocol = entry["Protocol"].upper()

            if ip not in ip_data:
                ip_data[ip] = {}

            ip_data[ip].setdefault(protocol, []).append(port)

        report = table("Compact Open Ports", "Host", "Protocol", "Ports")
        for ip, protocols in ip_data.items():
            for protocol, ports in protocols.items():
                if ports:
                    ports_str = ", ".join(
                        sorted(
                            set(map(str, ports)),
                            key=lambda value: (not value.isdigit(), value),
                        )
                    )
                    report.add_row(safe(ip), safe(protocol), safe(ports_str))
        console.print(report)



class FileManager:
    IGNORED_DIRECTORIES = {
        ".git", ".venv", ".tox", ".nox", ".agents", ".codex",
        ".tmp", ".temp", "build", "dist",
    }

    @staticmethod
    def get_files_paths_to_parse(directory=None):
        current_directory = Path(directory or Path.cwd())
        files_paths_to_parse = sorted(
            path
            for path in current_directory.rglob("*")
            if path.is_file()
            and path.suffix.lower() in {".gnmap", ".json"}
            and not any(
                part in FileManager.IGNORED_DIRECTORIES
                for part in path.relative_to(current_directory).parts[:-1]
            )
        )

        if not files_paths_to_parse:
            raise RuntimeError("No .gnmap or .json files found to parse.")

        return files_paths_to_parse


class ParserManager:
    """
    Delegates parsing to the correct parser
    based on file extension.
    """

    PARSERS = {
        ".gnmap": NmapParser,
        ".json": CensysParser,
    }

    @classmethod
    def parse(cls, file_path):
        ext = Path(file_path).suffix.lower()

        parser_class = cls.PARSERS.get(ext)

        if not parser_class:
            raise ValueError(f"Unsupported file format: {file_path}")

        parser = parser_class(file_path)
        return parser.parse_file()


def run(args):
    """
    Entry point for:
    javali_tools getNmapAndCensysToTable [--zip]

    --zip functionality:

    Instead of =>
    IP           Port  Protocol  State  Service   Info
    10.10.10.5   22    tcp       open   ssh       OpenSSH 8.2
    10.10.10.5   80    tcp       open   http      Apache 2.4
    10.10.10.5   443   tcp       open   https     nginx

    You print this:
    IP           PROTOCOL   PORTS
    10.10.10.5   TCP        22, 80, 443
    10.10.10.5   UDP        53, 161




    Parses all .gnmap and .json files in the current directory.
    """
    zip_output = args.zip
    files_paths = FileManager.get_files_paths_to_parse()
    all_data = []

    for file_path in files_paths:
        parsed_data = ParserManager.parse(file_path)
        if parsed_data:
            all_data.extend(parsed_data)

    if not all_data:
        raise RuntimeError("No data found to display.")

    report_generator = ReportGenerator(all_data, zip_output)
    report_generator.print_table()
