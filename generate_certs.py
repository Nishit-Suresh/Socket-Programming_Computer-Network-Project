"""
generate_certs.py — generates certs/ca, server, client keys and certificates.
Usage: pip install cryptography && python generate_certs.py
"""
import os, datetime, ipaddress
try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:
    print("Run: pip install cryptography"); raise SystemExit(1)

DIR  = "certs"
NOW  = datetime.datetime.utcnow()
EXP  = NOW + datetime.timedelta(days=3650)

def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def save_key(k, path):
    open(path,"wb").write(k.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))

def save_cert(c, path):
    open(path,"wb").write(c.public_bytes(serialization.Encoding.PEM))

def name(cn):
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ReliableFTP"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])

def sign(builder, key):
    return builder.serial_number(x509.random_serial_number()) \
                  .not_valid_before(NOW).not_valid_after(EXP) \
                  .sign(key, hashes.SHA256())

os.makedirs(DIR, exist_ok=True)

# CA
ca_key = new_key(); ca_name = name("ReliableFTP-CA")
ca_cert = sign(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
    .public_key(ca_key.public_key())
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True), ca_key)
save_key(ca_key, f"{DIR}/ca.key"); save_cert(ca_cert, f"{DIR}/ca.crt")
print("✔ CA generated")

# Server
sv_key = new_key()
sv_cert = sign(x509.CertificateBuilder().subject_name(name("127.0.0.1")).issuer_name(ca_name)
    .public_key(sv_key.public_key())
    .add_extension(x509.BasicConstraints(ca=False,path_length=None), critical=True)
    .add_extension(x509.SubjectAlternativeName([
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        x509.DNSName("localhost")]), critical=False), ca_key)
save_key(sv_key, f"{DIR}/server.key"); save_cert(sv_cert, f"{DIR}/server.crt")
print("✔ Server cert generated")

# Client
cl_key = new_key()
cl_cert = sign(x509.CertificateBuilder().subject_name(name("rftp-client")).issuer_name(ca_name)
    .public_key(cl_key.public_key())
    .add_extension(x509.BasicConstraints(ca=False,path_length=None), critical=True), ca_key)
save_key(cl_key, f"{DIR}/client.key"); save_cert(cl_cert, f"{DIR}/client.crt")
print("✔ Client cert generated")

print(f"\nAll certs saved to ./{DIR}/")
print("Run: python server.py --dir ./files")