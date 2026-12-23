"""One DNS identifier, a private ACME account and one atomic TLS bundle."""
import json
import logging
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import certifi
import josepy
from acme import challenges, client, errors, messages
from alibabacloud_alidns20150109 import models
from alibabacloud_alidns20150109.client import Client
from alibabacloud_tea_openapi.utils_models import Config
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as pem
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from OpenSSL import crypto

DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"
STATE = Path("/state")
BUNDLE = Path("/tls/bundle.json")
SECRET = Path("/run/secrets/alidns")


def save(path, data):
    tmp = path.with_suffix(".new")
    with tmp.open("w", encoding="ascii") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def private(key):
    return key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8,
                             pem.NoEncryption()).decode()


def account():
    path = STATE / "account.pem"
    if not path.exists():
        save(path, private(rsa.generate_private_key(65537, 3072)))
    jwk = josepy.JWKRSA(key=pem.load_pem_private_key(path.read_bytes(), None))
    net = client.ClientNetwork(jwk, timeout=30, user_agent="LayoLink")
    api = client.ClientV2(client.ClientV2.get_directory(DIRECTORY, net), net)
    request = messages.NewRegistration.from_data(terms_of_service_agreed=True)
    try:
        api.new_account(request)
    except errors.ConflictError as existing:
        net.account = messages.RegistrationResource(uri=existing.location, body=request)
    return api


def dns_client():
    if SECRET.stat().st_mode & 0o077:
        raise ValueError()
    identity, secret = SECRET.read_text().splitlines()
    if not identity.strip() or not secret.strip():
        raise ValueError()
    return Client(Config(access_key_id=identity, access_key_secret=secret,
                         endpoint="alidns.aliyuncs.com", protocol="HTTPS",
                         connect_timeout=10000, read_timeout=30000))


def cleanup():
    pending = False
    for path in STATE.glob("*.challenge"):
        try:
            record = path.stem
            if not re.fullmatch("[0-9]+", record):
                raise ValueError()
            dns_client().delete_domain_record(models.DeleteDomainRecordRequest(record_id=record))
            path.unlink()
        except Exception:
            pending = True
    return pending


def issue(domain, zone, delay):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), True)
           .sign(key, hashes.SHA256()))
    api = account()
    order = api.new_order(csr.public_bytes(pem.Encoding.PEM))
    auth, = order.authorizations
    if auth.body.identifier.value != domain:
        raise ValueError()
    if auth.body.status != messages.STATUS_VALID:
        challenge = next(c for c in auth.body.challenges if isinstance(c.chall, challenges.DNS01))
        response, value = challenge.response_and_validation(api.net.key)
        rr = ("_acme-challenge." + domain).removesuffix("." + zone)
        result = dns_client().add_domain_record(models.AddDomainRecordRequest(
            domain_name=zone, rr=rr, type="TXT", ttl=600, value=value))
        record = result.body.record_id
        if not re.fullmatch("[0-9]+", record):
            raise ValueError()
        (STATE / (record + ".challenge")).touch(mode=0o600)
        time.sleep(delay)
        api.answer_challenge(challenge, response)
    result = api.poll_and_finalize(order, datetime.now() + timedelta(minutes=5))
    return {"cert": result.fullchain_pem, "key": private(key)}


def validate(bundle, domain):
    leaf, *chain = x509.load_pem_x509_certificates(bundle["cert"].encode())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    key = pem.load_pem_private_key(bundle["key"].encode(), None)
    if domain not in names.get_values_for_type(x509.DNSName) or key.public_key() != leaf.public_key():
        raise ValueError()
    store = crypto.X509Store()
    store.load_locations(certifi.where())
    convert = crypto.X509.from_cryptography
    crypto.X509StoreContext(store, convert(leaf), list(map(convert, chain))).verify_certificate()
    return leaf


def cycle():
    domain = os.environ["TLS_DOMAIN"]
    zone = os.environ["ALIDNS_ZONE"]
    delay = int(os.environ.get("DNS_WAIT", "180"))
    if (os.environ.get("ACCEPT_LE_TOS") != "yes" or not 30 <= delay <= 1800
            or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", zone)
            or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", domain)
            or not ("." + domain).endswith("." + zone)):
        raise ValueError()
    # A previous interrupted deletion must not block future renewals.
    try:
        previous = BUNDLE.read_text(encoding="ascii")
        old = validate(json.loads(previous), domain)
    except (FileNotFoundError, ValueError, KeyError, TypeError, AttributeError,
            x509.ExtensionNotFound, crypto.X509StoreContextError):
        old = None
    if old:
        lifetime = old.not_valid_after_utc - old.not_valid_before_utc
        if old.not_valid_after_utc - datetime.now(timezone.utc) > lifetime / 3:
            if cleanup():
                raise RuntimeError()
            return
    cleanup()
    try:
        bundle = issue(domain, zone, delay)
        leaf = validate(bundle, domain)
        if old and old.not_valid_after_utc >= leaf.not_valid_after_utc:
            raise ValueError()
        if old:
            save(BUNDLE.with_name("previous.json"), previous)
        save(BUNDLE, json.dumps(bundle))
        print("TLS certificate installed", leaf.not_valid_after_utc.date())
    finally:
        if cleanup():
            print("DNS cleanup pending")
            raise RuntimeError()


def main():
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    retry = 900
    while True:
        try:
            cycle()
            retry = 900
            time.sleep(43200 + secrets.randbelow(1800))
        except Exception:
            print("ACME/DNS or storage failure, retry in", retry, "seconds")
            time.sleep(retry)
            retry = min(retry * 2, 21600)


if __name__ == "__main__":
    main()
