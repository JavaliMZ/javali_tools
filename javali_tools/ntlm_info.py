import base64
import socket
import ssl
import struct
from urllib.parse import urlparse
import http.client

from .presentation import print_key_value_panel


# AV Pair Types
SERVER_NAME = 1
DOMAIN_NAME = 2
SERVER_FQDN = 3
DOMAIN_FQDN = 4
PARENT_DOMAIN = 5
NEGOTIATE_VERSION = 0x02000000

REQ_FOR_CHALLENGE = "TlRMTVNTUAABAAAAFYIIYgAAAAAoAAAAAAAAACgAAAAAAAAAAAAAAA=="

REQ_FOR_CHALLENGE_BYTES = bytes([
    0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x15, 0x82, 0x08, 0x62,
    0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
])


class Type2Challenge:
    def __init__(self):
        self.raw = None
        self.server_name = ""
        self.domain_name = ""
        self.server_fqdn = ""
        self.domain_fqdn = ""
        self.parent_domain = ""
        self.os_version_number = ""
        self.os_version_string = ""

    def decode(self):
        raw = self.raw
        if not raw:
            raise RuntimeError("No NTLM challenge received")
        if not raw.startswith(b"NTLMSSP\x00") or len(raw) < 48:
            raise RuntimeError("Malformed NTLM Type 2 challenge")
        if struct.unpack_from("<I", raw, 8)[0] != 2:
            raise RuntimeError("Received NTLM message is not a Type 2 challenge")

        target_info_length = struct.unpack_from("<H", raw, 40)[0]
        offset = struct.unpack_from("<I", raw, 44)[0]
        end = offset + target_info_length
        if offset < 48 or end > len(raw):
            raise RuntimeError("NTLM target-info buffer is outside the message")
        data = raw[offset:end]

        while len(data) >= 4:
            av_id, av_len = struct.unpack_from("<HH", data)
            data = data[4:]
            if av_id == 0:
                break
            if av_len > len(data):
                raise RuntimeError("Malformed NTLM target-info AV pair")
            value = data[:av_len].decode("utf-16le", errors="replace")

            if av_id == SERVER_NAME:
                self.server_name = value
            elif av_id == DOMAIN_NAME:
                self.domain_name = value
            elif av_id == SERVER_FQDN:
                self.server_fqdn = value
            elif av_id == DOMAIN_FQDN:
                self.domain_fqdn = value
            elif av_id == PARENT_DOMAIN:
                self.parent_domain = value

            data = data[av_len:]

        flags = struct.unpack_from("<I", raw, 20)[0]
        if flags & NEGOTIATE_VERSION and len(raw) >= 56:
            major, minor = raw[48], raw[49]
            build = struct.unpack("<H", raw[50:52])[0]
            self.os_version_number = f"{major}.{minor}.{build}"

            if major == 10:
                if build >= 26100:
                    self.os_version_string = f"Windows 11 / Server 2025 (Build {build})"
                elif build >= 22000:
                    self.os_version_string = f"Windows 11 / Server 2022 (Build {build})"
                elif build >= 20348:
                    self.os_version_string = f"Windows 10 / Server 2022 (Build {build})"
                elif build >= 17623:
                    self.os_version_string = f"Windows 10 / Server 2019 (Build {build})"
                else:
                    self.os_version_string = f"Windows 10 / Server 2016 (Build {build})"
            else:
                self.os_version_string = self.os_version_number


class Target:
    def __init__(self, url):
        self.url = urlparse(url)
        self.challenge = Type2Challenge()
        if self.url.scheme.lower() not in {"http", "https", "smb", "rdp", "smtp"}:
            raise ValueError("Unsupported scheme; use http, https, smb, rdp, or smtp")
        if not self.url.hostname:
            raise ValueError("Target URL must include a hostname")

    def get_challenge(self):
        scheme = self.url.scheme.lower()

        if scheme in ("http", "https"):
            self._get_http_challenge()
        elif scheme == "smb":
            self._get_smb_challenge()
        elif scheme == "rdp":
            self._get_rdp_challenge()
        elif scheme == "smtp":
            self._get_smtp_challenge()
        else:
            raise ValueError("Unsupported scheme")

        self.challenge.decode()

    def _get_http_challenge(self):
        port = self.url.port or (443 if self.url.scheme == "https" else 80)
        conn_cls = (
            http.client.HTTPSConnection
            if self.url.scheme == "https"
            else http.client.HTTPConnection
        )

        context = ssl._create_unverified_context()
        with conn_cls(self.url.hostname, port, context=context, timeout=10) as conn:
            headers = {"Authorization": f"NTLM {REQ_FOR_CHALLENGE}"}
            conn.request("GET", self.url.path or "/", headers=headers)
            resp = conn.getresponse()
            hdr = resp.getheader("WWW-Authenticate")
        if not hdr or "NTLM" not in hdr:
            raise RuntimeError("NTLM not supported")

        token = next(
            (part.strip()[5:] for part in hdr.split(",") if part.strip().upper().startswith("NTLM ")),
            None,
        )
        if not token:
            raise RuntimeError("NTLM challenge token missing")
        self.challenge.raw = base64.b64decode(token, validate=True)

    def _get_smb_challenge(self):
        host = self.url.hostname
        port = self.url.port or 445

        with socket.create_connection((host, port), timeout=10) as s:
            s.sendall(REQ_FOR_CHALLENGE_BYTES)
            data = s.recv(4096)

        idx = data.find(b"NTLMSSP\x00")
        if idx == -1:
            raise RuntimeError("NTLM not supported over SMB")

        self.challenge.raw = data[idx:]

    def _get_rdp_challenge(self):
        host = self.url.hostname
        port = self.url.port or 3389

        with socket.create_connection((host, port), timeout=10) as raw_sock:
            context = ssl._create_unverified_context()
            with context.wrap_socket(raw_sock, server_hostname=host) as sock:
                nla = (
                    b"\x30\x37\xa0\x03\x02\x01\x60\xa1\x30\x30\x2e\x30\x2c\xa0\x2a\x04\x28"
                    + REQ_FOR_CHALLENGE_BYTES
                )
                sock.sendall(nla)
                data = sock.recv(4096)

        idx = data.find(b"NTLMSSP\x00")
        if idx == -1:
            raise RuntimeError("NTLM not supported over RDP")
        self.challenge.raw = data[idx:]

    def _get_smtp_challenge(self):
        host = self.url.hostname
        port = self.url.port or 25

        with socket.create_connection((host, port), timeout=10) as s:
            s.recv(1024)
            s.sendall(b"EHLO test\r\n")
            resp = s.recv(2048)

            if b"NTLM" not in resp.upper():
                raise RuntimeError("SMTP NTLM not supported")

            s.sendall(f"AUTH NTLM {REQ_FOR_CHALLENGE}\r\n".encode())
            resp = s.recv(4096)
        parts = resp.split()
        if len(parts) < 2:
            raise RuntimeError("SMTP NTLM challenge token missing")
        self.challenge.raw = base64.b64decode(parts[-1], validate=True)

    def print_info(self):
        c = self.challenge
        print_key_value_panel(
            "🔐 NTLM Type 2 Challenge",
            [
                ("Target URL", self.url.geturl()),
                ("Server name", c.server_name or "Not disclosed"),
                ("Domain name", c.domain_name or "Not disclosed"),
                ("Server FQDN", c.server_fqdn or "Not disclosed"),
                ("Domain FQDN", c.domain_fqdn or "Not disclosed"),
                ("Parent domain", c.parent_domain or "Not disclosed"),
                ("OS version", c.os_version_string or "Not disclosed"),
            ],
        )


def run(args):
    """
    Entry point for:
    javali_tools ntlm_info <url>
    """
    target = Target(args.url)
    target.get_challenge()
    target.print_info()
