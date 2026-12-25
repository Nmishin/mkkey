#!/usr/bin/env python3
"""Create a resident ed25519-sk SSH key with a custom Username and
Display name on the security key.

ssh-keygen always writes "openssh" into both fields. Otherwise the result is
the same as:
  ssh-keygen -t ed25519-sk -O resident -O application=RP -O user=USER \
    -f KEY_FILE -C COMMENT

Never overwrites existing credentials or files. See README.md.
"""
import base64
import hashlib
import os
import struct
import sys
from getpass import getpass
from pathlib import Path

from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
from fido2.hid import CtapHidDevice

# ---- Edit these before running ----
RP = "ssh:CHANGE_ME"             # -O application=, must start with "ssh:"
NAME = "CHANGE_ME"               # Username in ykman
DISPLAY = "CHANGE_ME"            # Display name in ykman
COMMENT = "CHANGE_ME"            # -C, stored only in the key files
KEY_FILE = Path("~/.ssh/id_ed25519_sk_CHANGE_ME").expanduser()  # -f
USER = ""                        # -O user=, optional, up to 31 bytes
# -----------------------------------

USER_ID = USER.encode().ljust(32, b"\0")
KEY_TYPE = b"sk-ssh-ed25519@openssh.com"
FLAGS = 0x01 | 0x20              # touch required | resident


def s(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def write_new(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


if any("CHANGE_ME" in str(v) for v in (RP, NAME, DISPLAY, COMMENT, KEY_FILE)):
    sys.exit("Replace every CHANGE_ME at the top of the script first")
if not RP.startswith("ssh:"):
    sys.exit('RP must start with "ssh:"')
if len(USER.encode()) > 31:
    sys.exit("USER must be at most 31 bytes")

pub_file = Path(f"{KEY_FILE}.pub")
for path in (KEY_FILE, pub_file):
    if path.exists():
        sys.exit(f"{path} already exists, nothing was changed")
KEY_FILE.parent.mkdir(mode=0o700, exist_ok=True)

devs = list(CtapHidDevice.list_devices())
if len(devs) != 1:
    sys.exit(f"Need exactly one FIDO key connected, found {len(devs)}")
ctap = Ctap2(devs[0])
cp = ClientPin(ctap)
pin = getpass("PIN: ")

# Refuse to continue if this application already exists on the YubiKey
token = cp.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
credman = CredentialManagement(ctap, cp.protocol, token)
if credman.get_metadata()[CredentialManagement.RESULT.EXISTING_CRED_COUNT]:
    rp_hash = hashlib.sha256(RP.encode()).digest()
    for rp in credman.enumerate_rps():
        if rp[CredentialManagement.RESULT.RP_ID_HASH] == rp_hash:
            sys.exit(f"{RP} already exists on the YubiKey, nothing was changed")

token = cp.get_pin_token(pin, ClientPin.PERMISSION.MAKE_CREDENTIAL, RP)
cdh = hashlib.sha256(os.urandom(32)).digest()
print("Touch the YubiKey...")
result = ctap.make_credential(
    cdh,
    {"id": RP, "name": RP},
    {"id": USER_ID, "name": NAME, "displayName": DISPLAY},
    [{"type": "public-key", "alg": -8}],  # ed25519
    extensions={"credProtect": 2},        # same as ssh-keygen -O resident
    options={"rk": True},
    pin_uv_param=cp.protocol.authenticate(token, cdh),
    pin_uv_protocol=cp.protocol.VERSION,
)
cred = result.auth_data.credential_data
pk = cred.public_key[-2]

# OpenSSH key files. The "private" file holds only a handle, not the secret.
app, comment = RP.encode(), COMMENT.encode()
pub_blob = s(KEY_TYPE) + s(pk) + s(app)
priv = os.urandom(4) * 2 + s(KEY_TYPE) + s(pk) + s(app)
priv += bytes([FLAGS]) + s(cred.credential_id) + s(b"") + s(comment)
priv += bytes(range(1, -len(priv) % 8 + 1))
blob = b"openssh-key-v1\0" + s(b"none") + s(b"none") + s(b"")
blob += struct.pack(">I", 1) + s(pub_blob) + s(priv)
b64 = base64.b64encode(blob).decode()
pem = ["-----BEGIN OPENSSH PRIVATE KEY-----"]
pem += [b64[i:i + 70] for i in range(0, len(b64), 70)]
pem += ["-----END OPENSSH PRIVATE KEY-----", ""]

pub_line = b" ".join([KEY_TYPE, base64.b64encode(pub_blob), comment]) + b"\n"
write_new(KEY_FILE, "\n".join(pem).encode(), 0o600)
write_new(pub_file, pub_line, 0o644)
print(f"Saved {KEY_FILE} and {pub_file}\n{pub_line.decode()}", end="")
