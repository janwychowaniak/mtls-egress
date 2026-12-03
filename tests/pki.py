"""Certificates for the tests, generated per run and never committed."""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def now():
    return datetime.now(timezone.utc)


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def cert_pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key, password=None):
    encryption = (serialization.BestAvailableEncryption(password) if password
                  else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, encryption)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


class Leaf:
    def __init__(self, cert, key):
        self.cert, self.key = cert, key
        self.cert_pem, self.key_pem = cert_pem(cert), key_pem(key)


class Ca:
    def __init__(self, cn, not_before=None, not_after=None):
        self.key = new_key()
        self.cn = cn
        pub = self.key.public_key()
        self.cert = (
            x509.CertificateBuilder()
            .subject_name(_name(cn)).issuer_name(_name(cn))
            .public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(not_before or now() - timedelta(days=1))
            .not_valid_after(not_after or now() + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
            .sign(self.key, hashes.SHA256()))
        self.cert_pem = cert_pem(self.cert)

    def issue(self, cn, *, server=False, dns=None, not_before=None, not_after=None, key=None):
        key = key or new_key()
        pub = key.public_key()
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(cn)).issuer_name(self.cert.subject)
            .public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(not_before or now() - timedelta(hours=1))
            .not_valid_after(not_after or now() + timedelta(days=365, hours=-1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                           critical=False))
        if dns:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(d) for d in dns]), critical=False)
        return Leaf(builder.sign(self.key, hashes.SHA256()), key)


def sha256_colon(cert):
    return ":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256()))
