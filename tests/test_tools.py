import contextlib
import io
import sys
import struct
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


class NmapParserTests(unittest.TestCase):
    def test_parser_handles_gnmap_port_and_cve_fields(self):
        fake_tabulate = types.ModuleType("tabulate")
        fake_tabulate.tabulate = lambda *args, **kwargs: "table"
        fake_termcolor = types.ModuleType("termcolor")
        fake_termcolor.colored = lambda value, color: value
        with patch.dict(
            sys.modules,
            {"tabulate": fake_tabulate, "termcolor": fake_termcolor},
        ):
            from javali_tools.getNmapAndCensysToTable import NmapParser

            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "scan.gnmap"
                path.write_text(
                    "Host: 192.0.2.10 ()\tPorts: 443/open/tcp//https//Apache CVE-2024-1234/\n",
                    encoding="utf-8",
                )
                self.assertEqual(
                    NmapParser(path).parse_file(),
                    [
                        {
                            "IP": "192.0.2.10",
                            "Port": "443",
                            "Protocol": "tcp",
                            "State": "open",
                            "Service": "https",
                            "Info": "Apache CVE-2024-1234",
                            "CVEs": "CVE-2024-1234",
                        }
                    ],
                )

    def test_file_manager_recurses_but_ignores_local_tool_state(self):
        from javali_tools.getNmapAndCensysToTable import FileManager

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = root / "results" / "scan.gnmap"
            ignored = root / ".venv" / "metadata.json"
            expected.parent.mkdir()
            ignored.parent.mkdir()
            expected.write_text("Host: 192.0.2.1 ()\n", encoding="utf-8")
            ignored.write_text("{}", encoding="utf-8")

            self.assertEqual(FileManager.get_files_paths_to_parse(root), [expected])

    def test_censys_parser_rejects_non_array_services(self):
        from javali_tools.getNmapAndCensysToTable import CensysParser

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "results.json"
            path.write_text(
                '[{"ip": "192.0.2.1", "services": null}]', encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "services must be an array"):
                CensysParser(path).parse_file()


class NtlmParserTests(unittest.TestCase):
    def test_type2_decoder_reads_all_av_pairs_until_eol(self):
        from javali_tools.ntlm_info import Type2Challenge

        target_info = b"".join(
            struct.pack("<HH", av_id, len(value)) + value
            for av_id, value in (
                (1, "SERVER".encode("utf-16le")),
                (2, "DOMAIN".encode("utf-16le")),
            )
        ) + b"\x00\x00\x00\x00"
        message = bytearray(b"NTLMSSP\x00" + struct.pack("<I", 2))
        message.extend(b"\x00" * (40 - len(message)))
        message.extend(struct.pack("<HHI", len(target_info), 0, 48))
        message.extend(target_info)

        challenge = Type2Challenge()
        challenge.raw = bytes(message)
        challenge.decode()
        self.assertEqual(challenge.server_name, "SERVER")
        self.assertEqual(challenge.domain_name, "DOMAIN")

    def test_type2_decoder_rejects_bad_offsets(self):
        from javali_tools.ntlm_info import Type2Challenge

        challenge = Type2Challenge()
        challenge.raw = b"NTLMSSP\x00" + b"\x02\x00\x00\x00" + b"\x00" * 40
        with self.assertRaises(RuntimeError):
            challenge.decode()


class CliTests(unittest.TestCase):
    def test_help_does_not_import_optional_tool_dependencies(self):
        from javali_tools.cli import main

        with self.assertRaises(SystemExit) as result, contextlib.redirect_stdout(
            io.StringIO()
        ):
            main(["--help"])
        self.assertEqual(result.exception.code, 0)

    def test_threads_must_be_positive(self):
        from javali_tools.cli import main

        with self.assertRaises(SystemExit) as result, contextlib.redirect_stderr(
            io.StringIO()
        ):
            main(["get_ips_from_domains", "domains.txt", "--threads", "0"])
        self.assertEqual(result.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
