import socket
import ssl
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes

try:
    from .presentation import console, print_key_value_panel, print_section, table
except ImportError:  # pragma: no cover - supports direct script execution
    from presentation import console, print_key_value_panel, print_section, table



def get_certificate(hostname, port=443, timeout=10):
    """Fetch a DER certificate, retrying without trust validation if needed."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                return ssock.getpeercert(binary_form=True)
    except ssl.SSLError:
        console.print(
            "[yellow]⚠ Verification failed; retrying without validation.[/]"
        )

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                return ssock.getpeercert(binary_form=True)

def format_name(name):
    return ", ".join(f"{attr.oid._name}={attr.value}" for attr in name)


def print_certificate_info(cert):
    """Render certificate details as a readable terminal report."""
    # newer versions of cryptography use `not_valid_before`/`not_valid_after`
    if hasattr(cert, "not_valid_before_utc"):
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    else:
        not_before = cert.not_valid_before
        not_after = cert.not_valid_after

    if not_before.tzinfo is None:
        not_before = not_before.replace(tzinfo=timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)

    now = datetime.now(timezone.utc)
    days_left = (not_after - now).days

    if days_left < 0:
        status = "❌ EXPIRED"
    elif days_left < 30:
        status = "⚠️ Expiring Soon"
    else:
        status = "✅ Valid"

    validity = [
        ("Not before", not_before.strftime("%Y-%m-%d %H:%M:%S %Z")),
        ("Not after", not_after.strftime("%Y-%m-%d %H:%M:%S %Z")),
        ("Remaining", f"{days_left} days — {status}"),
    ]

    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        dns_names = san.value.get_values_for_type(x509.DNSName)

        san_names = dns_names or ["None found"]
    except x509.ExtensionNotFound:
        san_names = ["None found"]

    public_key = cert.public_key()
    key_values = [("Type", public_key.__class__.__name__)]
    if hasattr(public_key, "key_size"):
        key_values.append(("Size", f"{public_key.key_size} bits"))
    key_table = table("Public Key", "Property", "Value", expand=False)
    for label, value in key_values:
        key_table.add_row(label, value)

    sha1_fp = cert.fingerprint(hashes.SHA1()).hex()
    sha256_fp = cert.fingerprint(hashes.SHA256()).hex()

    san_table = table("Subject Alternative Names", "DNS name", expand=False)
    for name in san_names:
        san_table.add_row(str(name))

    fingerprint_table = table("Fingerprints", "Algorithm", "Digest")
    fingerprint_table.add_row(
        "SHA-1", ":".join(sha1_fp[i : i + 2] for i in range(0, len(sha1_fp), 2))
    )
    fingerprint_table.add_row(
        "SHA-256", ":".join(sha256_fp[i : i + 2] for i in range(0, len(sha256_fp), 2))
    )

    print_key_value_panel(
        "🔐 SSL Certificate",
        [
            ("Subject", format_name(cert.subject)),
            ("Issuer", format_name(cert.issuer)),
            ("Serial", hex(cert.serial_number)),
        ],
    )
    print_key_value_panel("⏳ Validity", validity)
    print_section(
        "🔎 Certificate Details",
        san_table,
        key_table,
        fingerprint_table,
    )
    console.print()


def run(args):
    if not 1 <= args.port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    hostname = args.target
    port = args.port

    der_cert = get_certificate(hostname, port)
    cert = x509.load_der_x509_certificate(der_cert)
    print_certificate_info(cert)




if __name__ == "__main__":
    class test_args:
        target = "google.pt"
        port = 443
    run(test_args())
