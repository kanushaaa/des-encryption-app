# DES Message Encryption System

A desktop app that encrypts and decrypts messages with DES and shows why DES is no longer secure.

## Features

- **Encrypt:** type a message and an 8-character key to get the ciphertext in hex.
- **Decrypt:** paste the hex ciphertext and the same key to get the message back.
- **Security Analysis:**
  - **Avalanche effect:** flips one bit of the message or key and shows how many of the 64 ciphertext bits change (about 50% expected).
  - **Reduced-key brute force:** recovers a key when only 16, 20 or 24 bits are unknown, with live progress and keys per second.
  - **56-bit estimate:** uses the measured speed to estimate the time needed to try all 2^56 keys, compared with a machine doing 1 billion keys per second.

## Tech stack

- Python 3
- [pycryptodome](https://pycryptodome.readthedocs.io/) for DES
- [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter) for the GUI

## How to run

```bash
git clone https://github.com/kanushaaa/des-encryption-app.git
cd des-encryption-app
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python main.py
```

## How it works

- DES uses 64-bit blocks and a 64-bit key, of which only 56 bits are used (the last bit of each key byte is a parity bit).
- Messages are padded to a multiple of 8 bytes (PKCS7).
- The brute force is a known-plaintext attack: it encrypts a known block with every guessed key until the ciphertext matches.
- The full-key time is calculated as 2^56 divided by the measured keys per second. On average a key is found in half that time.

## Notes

- ECB mode is used to keep the project simple. ECB leaks patterns, so real systems should use a mode like CBC or GCM, and a modern cipher such as AES.
- `main_old.py` is the earlier plain Tkinter version.
- On some Anaconda setups on macOS, `darkdetect` crashes because of a broken `pyobjc`. `main.py` includes a small workaround at the top.

## Why DES is insecure

A 56-bit key means only about 72 quadrillion possible keys. That is within reach of modern hardware, and dedicated machines have broken DES in days or hours.

## Author

Kanusha Sharma