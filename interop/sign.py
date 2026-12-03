"""Sign one checkout request with an independent RFC 9421 implementation.

Usage: python3 sign.py <authority> <agent-url>
Prints JSON with the agent's public key (x, y) and the three headers.
Needs: pip install http-message-signatures cryptography requests
"""
import base64
import datetime
import hashlib
import json
import sys

import requests
from cryptography.hazmat.primitives.asymmetric import ec
from http_message_signatures import HTTPMessageSigner, MappingKeyResolver, algorithms

authority, agent_url = sys.argv[1], sys.argv[2]


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


key = ec.generate_private_key(ec.SECP256R1())
numbers = key.public_key().public_numbers()
x, y = b64url(numbers.x.to_bytes(32, "big")), b64url(numbers.y.to_bytes(32, "big"))
# RFC 7638 JWK thumbprint, as Web Bot Auth requires for keyid
keyid = b64url(hashlib.sha256(json.dumps({"crv": "P-256", "kty": "EC", "x": x, "y": y}, separators=(",", ":")).encode()).digest())

request = requests.Request("POST", f"http://{authority}/checkout", headers={"Signature-Agent": f'agent1="{agent_url}"'}).prepare()
now = datetime.datetime.now(datetime.timezone.utc)
signer = HTTPMessageSigner(
    signature_algorithm=algorithms.ECDSA_P256_SHA256,
    key_resolver=MappingKeyResolver(public_keys={}, private_keys={keyid: key}),
)
signer.sign(
    request,
    key_id=keyid,
    label="sig1",
    tag="web-bot-auth",
    created=now,
    expires=now + datetime.timedelta(minutes=5),
    covered_component_ids=("@authority", "@method", "@path", '"signature-agent";key="agent1"'),
)

print(json.dumps({
    "x": x,
    "y": y,
    "headers": {h: request.headers[h] for h in ("Signature-Agent", "Signature-Input", "Signature")},
}))
