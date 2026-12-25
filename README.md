# mkkey: SSH keys on a YubiKey with a readable name

Creates a resident `ed25519-sk` SSH key on a FIDO2 security key, with your own
**Username** and **Display name** instead of `openssh`.

## Why

`ssh-keygen` hardcodes `openssh` as both the username and the display name of
every resident key. There is no option to change it: `-O user=` only sets a
hidden user ID. With several keys the list is hard to read:

```
$ ykman fido credentials list
Credential ID  RP ID         Username  Display name
1a2b3c4d...    ssh:          openssh   openssh
5e6f7a8b...    ssh:personal  openssh   openssh
```

With this script:

```
Credential ID  RP ID         Username  Display name
1a2b3c4d...    ssh:work      alice     work
5e6f7a8b...    ssh:personal  alice     personal
```

Renaming a key afterwards with `fido2-token -S -c` requires the `credMgmt`
option. Older YubiKeys, such as firmware 5.4.3, don't have it, and YubiKey
firmware can't be upgraded. On those keys, the name has to be set when the key
is created, which is what this script does.

## What it does

1. Stops if the key files already exist, or if the security key already has a
   credential with the same RP ID.
2. Creates the credential over CTAP2, using
   [python-fido2](https://github.com/Yubico/python-fido2).
3. Writes ordinary OpenSSH private and public key files.

It never deletes or changes existing credentials. As with any `-sk` key, the
"private" file contains only a key handle and is useless without the security
key.

## Requirements

- A FIDO2 security key with ed25519 support (YubiKey firmware 5.2.3 or later)
  and a FIDO2 PIN. To set a PIN: `ykman fido access change-pin`
- Python 3.11 or later
- OpenSSH 8.2 or later, built with FIDO support

## Usage

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Edit the settings at the top of `mkkey.py`:

| Setting | Example | `ssh-keygen` option | Can be changed later? |
|---|---|---|---|
| `RP` | `ssh:personal` | `-O application=` | No |
| `NAME` | `alice` | none | Only with `credMgmt` |
| `DISPLAY` | `personal` | none | Only with `credMgmt` |
| `COMMENT` | `alice@laptop` | `-C` | Yes, with `ssh-keygen -c` |
| `KEY_FILE` | `~/.ssh/id_ed25519_sk_personal` | `-f` | Yes, rename the files |
| `USER` | `big` or empty | `-O user=` | No |

Connect exactly one security key and run:

```bash
.venv/bin/python mkkey.py
```

Enter the PIN and touch the key. Then check the result:

```bash
ykman fido credentials list
ssh -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519_sk_personal user@host
```

The script doesn't ask for a passphrase. To add one:

```bash
ssh-keygen -p -f ~/.ssh/id_ed25519_sk_personal
```

## Good to know

- **Moving to a new computer.** Copy the key files, or export them from the
  security key with `ssh-keygen -K`. The export loses your comment and file
  name: the comment becomes the RP ID, and the file is named
  `id_ed25519_sk_rk_<application>_<user>`.
- **Two security keys.** Set a different `USER` on each one, so that files
  exported with `ssh-keygen -K` get different names. Register both public keys
  on your servers.
- **`sk-ssh-ed25519@openssh.com`** in the public key is the key type, not a
  name. It can't be changed.

## Tested on

| Device | Firmware |
|---|---|
| YubiKey 5 NFC | 5.2.7 |
| YubiKey 5C Nano | 5.4.3 |

Both were tested over USB.
