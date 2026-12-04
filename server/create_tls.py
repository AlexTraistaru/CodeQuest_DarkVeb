"""Local development CA and server certificate. Keep all private keys off GitHub."""
import argparse
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

p=argparse.ArgumentParser();p.add_argument('--ip',required=True,help='Laptop IPv4 on the local Wi-Fi');args=p.parse_args()
ip=ipaddress.ip_address(args.ip)
folder=Path(__file__).resolve().parent/'tls';folder.mkdir(exist_ok=True)
if any(folder.iterdir()): raise SystemExit('TLS folder already exists. Move it before generating a new CA.')
now=datetime.now(timezone.utc)
ca=rsa.generate_private_key(public_exponent=65537,key_size=3072)
key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'CodeQuest development CA')])
server_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'CodeQuest LAN server')])
def builder(subject,issuer,pub,days):
    return x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=days))
root=builder(ca_name,ca_name,ca.public_key(),365).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),True).sign(ca,hashes.SHA256())
cert=builder(server_name,ca_name,key.public_key(),90).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip),x509.IPAddress(ipaddress.ip_address('127.0.0.1')),x509.IPAddress(ipaddress.ip_address('10.0.2.2')),x509.DNSName('localhost')]),False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(ca,hashes.SHA256())
(folder/'ca.crt').write_bytes(root.public_bytes(serialization.Encoding.PEM))
(folder/'server.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
(folder/'server.key').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
(folder/'server.key').chmod(0o600)
# CA signing key deliberately not persisted. Regenerate CA and reinstall if IP changes.
print('Copy ONLY tls/ca.crt to test phone and install as a CA. Server certificate and key stay on laptop.')
print(f'https://{ip}:8443')
