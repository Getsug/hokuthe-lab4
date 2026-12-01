# El Gamal / AES-GCM / HMAC Client

A Tkinter client for the course crypto server. It has three independent workflows:

1. **Certificate + El Gamal.** Fetch a user's certificate and verify it with the CA's pre-installed RSA key (RSA-PSS, SHA-256). Encrypt a fresh 256-bit AES key for that user with El Gamal. Decrypt a key someone sent you.
2. **AES-GCM.** Get a key from the server, encrypt files locally, and have the server decrypt them.
3. **HMAC.** Get a key from the server, compute the course-specific HMAC locally, and have the server verify it.

The protocol is defined in [crypto_message_spec_v3.md](crypto_message_spec_v3.md). The requirements are in [requirements_v2.md](requirements_v2.md) and the design is in [design_v1.md](design_v1.md).

> The server is a teaching server: keys and files cross the network unencrypted and your username is the only credential. Do not send real secrets.

## Installation

Requires Python 3.14.7 (the version this was built and tested with) with Tkinter, which is included in the standard Windows installer.

```
pip install -r requirements.txt
```

The only third-party package is `cryptography` (pinned in `requirements.txt`). Keep `Pre_installed_CA_information.txt` in the same folder as `elgamal_client.py`.

## Starting the application

```
python elgamal_client.py
```

Enter the **server IP / host**, **port** (default `8080`) and **your username** in the bar at the top. They are never saved to disk. On start the program creates `Results/outputs/` and `Results/received/`, loads the CA data, and runs the self-tests (see below). Any failure is shown in red at the top and in the status area, and the affected buttons stay disabled.

## Using it

Only one operation runs at a time. While it runs, the conflicting buttons and file fields are disabled and a progress bar moves at the bottom. Results appear in the status area at the bottom. Network work runs in a background thread, so the window stays responsive.

Before any file is replaced the program asks you to confirm. Nothing is overwritten without a yes.

### Certificate + El Gamal

**Sending a key**
1. Type the recipient's Andrew ID and click **Fetch & Verify Certificate**. The certificate is saved exactly as received to `Results/received/cert_<id>.txt`, but only after it passes verification. A certificate that fails is reported as *rejected*, is not saved, and its key is never used.
2. Choose the key to encrypt, then click **Encrypt AES Key**:
   - **Generate a new random AES key** (default), or
   - **Use an existing AES key file**: browse to a Base64 key file (44 characters that decode to 32 bytes, for example a `.key` file from the AES-GCM workflow). A file that is not valid is refused and nothing is written. Your file is only read, never changed.

   Either way the program writes two files to `Results/outputs/`, named after the recipient's certificate username: `<recipient>_original_aes.key` (the original key, 44 Base64 characters, no trailing newline) and `<recipient>_encrypted_aes_key.txt` (the El Gamal-encrypted key). Send the `..._encrypted_aes_key.txt` file to the recipient. If either file already exists you are asked before it is replaced.
3. If the recipient's public key is 1, a security warning is shown, because the ciphertext would not be confidential.

**Receiving a key** (the *Receive / Decrypt* section)
1. Click **Fetch & Verify Own Certificate**. It uses your username from the top bar, which must not contain dots. If a saved copy exists it is fully re-verified instead of downloaded again.
2. Choose the ciphertext file you received (11 lines) and your **private exponent file**, for example `private_key.txt`. It must contain one decimal integer.
3. Click **Decrypt El Gamal Key**. The program first checks that your private exponent matches the public key in your certificate. The recovered key is shown masked. **Reveal** shows it for 30 seconds, **Hide** masks it again, and **Save recovered key** writes `aes_b64_<your username>.key` (named after your verified own certificate) after asking before replacing an existing file. The file holds exactly the 44 Base64 characters, with no trailing newline.

Your private exponent is only read. It is never displayed, logged, sent anywhere or modified, and the program never creates or overwrites `private_key.txt` or `public_key.txt`.

### AES-GCM

1. Choose where the key comes from:
   - **Get New AES Key**: asks the server for a key (`get_key`). It is held in memory for a single use.
   - **Load Existing AES Key**: browse to a Base64 key file (44 characters that decode to 32 bytes). Get New AES Key is then disabled.
2. Choose a file and click **Encrypt File**. The encrypted file is saved as `<name>.enc` (for example `report.txt.enc`, default folder `Results/outputs/`). The maximum file size is 1,048,548 bytes.
   - With a **new server key**, `<name>.key` is written together with the `.enc` file, and the key is then cleared. Click Get New AES Key again for the next file.
   - With an **existing key file**, only `<name>.enc` is written. Your key file is neither copied nor changed, and it can be used again. A server key that is being held is left alone.
3. To decrypt: choose the `.enc` file and its `.key` file and click **Decrypt File**. The server returns the plaintext, which is saved to `Results/outputs/` (with `_decrypted` added to the name if the file already exists). You can change the destination.

### HMAC

1. **Get HMAC Key** (single use).
2. Choose a file and click **Compute HMAC**. This writes `<name>.hmac` and `<name>.hmackey` together.
3. To check: choose the original file, the `.hmac` file and the `.hmackey` file, and click **Verify HMAC**. There are three distinct results:
   - **VERIFIED**: the server confirms the HMAC matches.
   - **FAILED**: the HMAC does not match. This is a normal answer, not an error.
   - **ERROR**: bad input, connection problem, server error or malformed reply.

The HMAC is the course design (spec section 6), not RFC 2104: `SHA-256(Ko || SHA-256(Ki || data))` with 32-byte `Ki`/`Ko` and no block padding. Python's `hmac` module is not used.

## Input and output files

| File | Folder | Contents |
|---|---|---|
| `Pre_installed_CA_information.txt` | application folder (input) | `p`, `alpha` and the CA's RSA public key |
| `crypto_message_spec_v3.md` | application folder (input) | protocol specification |
| `private_key.txt` | anywhere (input, you choose it) | your El Gamal private exponent, one decimal integer |
| `cert_<id>.txt` | `Results/received/` | certificate, raw bytes with CRLF line endings, saved only if verified |
| `<cert_username>_original_aes.key` | `Results/outputs/` | the original AES key of the El Gamal workflow (new or existing): 44 Base64 characters, no trailing newline. `<cert_username>` is the recipient |
| `<cert_username>_encrypted_aes_key.txt` | `Results/outputs/` | the El Gamal-encrypted AES key: 11 lines, each 12 Base64 characters (`sigma` and `y2`), each ending in CRLF |
| `<any>.key` (existing key) | anywhere (input, you choose it) | a Base64 AES key (44 characters, 32 bytes) to encrypt with El Gamal or to use for AES-GCM encryption. Only read |
| `aes_b64_<cert_username>.key` | `Results/outputs/` | the AES key recovered by decrypting a received ciphertext: 44 Base64 characters (32-byte key), no trailing newline. `<cert_username>` is the username of your verified own certificate |
| `<name>.enc` | `Results/outputs/` | AES-GCM file: nonce (12) + ciphertext + tag (16) |
| `<name>.key` | next to its `.enc` | the AES key as Base64 text. Written only when the key came from the server |
| `<name>.hmac` | `Results/outputs/` | the 32-byte HMAC as Base64 text |
| `<name>.hmackey` | next to its `.hmac` | the HMAC key as Base64 text |
| `test_results.txt` | `Results/tests/` | readable report of the last test run (see Testing) |

Several of these files contain secret keys. `Results/outputs/`, `Results/received/`, `*.key`, `*.hmackey`, `aes_key_*` and `private_*.txt` are excluded by `.gitignore`. Do not commit them. `Results/tests/test_results.txt` holds no secrets and is not ignored, so it can be committed.

Files that must stay together (for example `.key` and `.enc`) are written as a group. If a write fails, existing files are restored or kept, and nothing is deleted. A hard crash exactly between two replacements could leave a new file next to an old one. In that case leftover `.tmp` / `.bak` files are listed (never deleted) the next time the program starts.

## Self-tests

At startup the program checks its own implementation against the specification's test vectors:

| Test | Disables if it fails |
|---|---|
| message framing | all network operations |
| AES-GCM (`check_aes_vector()`) | AES-GCM encryption and server decryption |
| HMAC (`check_hmac_vectors()`) | HMAC compute and verify |
| test certificate (`check_cert_vector()`) | certificate fetching and all El Gamal operations |

The certificate test needs `Pre_installed_CA_information.txt`. If that file is missing or unreadable, certificate features are disabled and the reason is shown.

## Testing

```
python -m tests
```

This runs the whole suite and automatically saves a readable report to **`Results/tests/test_results.txt`**, replacing the previous one. The report is saved whether the tests pass or fail, and the command exits with a non-zero status on failure. It contains:

- the date and time, command, duration, and the Python, `cryptography` and platform versions;
- a summary (total, passed, failed, errors, skipped, and an overall PASSED or FAILED);
- one line per test, grouped by test module, with its outcome and time (skipped tests show their reason);
- the full detail of every failure and error.

`python -m unittest discover -s tests -t .` also runs the tests, but does not save a report.

The tests cover:

- the spec vectors (framing, AES-GCM, both HMAC vectors, the test certificate);
- strict certificate checks;
- El Gamal round trips and ciphertext validation;
- protocol and reply-hardening cases against an in-process fake server on `127.0.0.1`;
- injected-failure tests of the file-writing code;
- every workflow through the service layer, including El Gamal and AES-GCM with a new or an existing key file;
- the GUI logic and a Tk-driven smoke test of each workflow;
- the saved test report itself.

The GUI smoke tests are skipped when no display is available. The fake server only proves that the client agrees with itself, so the spec vectors are the real correctness check. Testing against the real server is done by hand by entering its address and your username in the application.

## Project structure

```
elgamal_client.py                  the whole application, in labelled layers:
                                   constants/errors, validation, crypto, certificates,
                                   protocol, storage, self-tests, services, GUI
Pre_installed_CA_information.txt   CA public key and parameters (input)
requirements.txt                   pinned dependency
tests/                             unittest suite, the fake server, and the runner
                                   (python -m tests saves Results/tests/test_results.txt)
Results/outputs/  Results/received/  Results/tests/   created at runtime
requirements_v2.md  design_v1.md   requirements and design
interrogation.md                   written answers to the design questions
```
