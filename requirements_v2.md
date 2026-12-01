# Requirements v2 — El Gamal / AES-GCM / HMAC Cryptographic Client

Supersedes `requirements_v1.md`. Duplicates from v1 are merged and requirements are regrouped and renumbered by topic. Each v1 requirement is carried forward or replaced by a decision recorded in the approved review answers. `crypto_message_spec_v3.md` (the "spec") is authoritative.

**Revisions.**
1. D9, F2, S1 and T2: the recovered El Gamal AES key is saved as `Results/outputs/aes_b64_<cert_username>.key`.
2. E4, E7, E10, A1–A5, A8, F2, S1, S4, D10, T2, T5: the El Gamal output files are renamed to `<cert_username>_original_aes.key` and `<cert_username>_encrypted_aes_key.txt`. The El Gamal workflow can also encrypt an existing AES key file. AES-GCM encryption has two key sources (a new server key, or a loaded key file) and saves the encrypted file as `<name>.enc`. Test results are saved automatically to `Results/tests/test_results.txt`.

## 0. Overview

A Python/Tkinter client for the course crypto server. It supports three independent workflows:

1. **Certificate + El Gamal.** Fetch a user's certificate and verify it with the CA's pre-installed RSA public key (RSA-PSS, SHA-256). Generate a random 256-bit AES key, Base64-encode it (44 characters), and El Gamal-encrypt it in 4-character groups under the recipient's certified public key. Also decrypt a received El Gamal ciphertext with the user's own private exponent.
2. **AES-GCM.** Obtain a key from the server, encrypt files locally, and use the server to decrypt.
3. **HMAC.** Obtain a key from the server, compute the course-specific HMAC locally, and use the server to verify it.

Key material is never reused across workflows.

## 1. General and Environment

- **G1.** Python **3.14.7**. Compatibility with Tkinter and the `cryptography` package must be verified.
- **G2.** The main deliverable is `elgamal_client.py`. It is self-contained and has a clear entry point (`main()` and `if __name__ == "__main__":`).
- **G3.** Allowed dependencies are the standard library and `cryptography`. A `requirements.txt` pins `cryptography`. No third-party UI libraries.
- **G4.** `README.md` covers installation, startup, usage, testing, project structure, and every input and output file (see §12).
- **G5.** The implementation must not rely on hard-coded user-specific secrets. The only pre-installed secret-free input is `Pre_installed_CA_information.txt`.
- **G6.** `hashlib` is used for SHA-256 in the HMAC. Python's `hmac` module and any standard HMAC implementation are forbidden (spec §6).
- **G7.** Usernames and server addresses are never persisted to disk (see U6).

## 2. Protocol and Networking

- **N1.** Every message uses the spec §3 framing:
  - a 4-byte **big-endian unsigned** `header_len`;
  - a UTF-8 JSON object header of at most **1000 bytes** (byte count, not character count) containing `type`, `username` and `payload_len`;
  - exactly `payload_len` raw payload bytes.
- **N2.** Receive loops read exactly the required number of bytes (never a single `recv()`). A connection closed mid-read is an ERROR.
- **N3.** Use **one connection per request**.
- **N4.** Timeouts: **10 s** to connect, **30 s** per read. The server's idle timeout is 60 s. There is no Cancel button.
- **N5.** Reply hardening. The client rejects the reply and reports ERROR if any of these hold:
  - the reply `header_len` exceeds 1000;
  - the header is not valid UTF-8 or not a JSON object;
  - the reply type is not valid for the request, or required fields are missing;
  - the reply `payload_len` exceeds the operation's limit:
    - 1,048,576 bytes for `decrypt_result`;
    - **4 KiB** for `certificate_result` (a defensive application limit, not a spec limit);
    - 0 for `key_result` and `verify_result`.
- **N6.** All Base64 fields (keys, HMAC, certificate signature) use **standard Base64 with `=` padding**, never URL-safe.
- **N7.** Request validation happens client-side before any connection is opened (see §3). Rejected input produces a client-side error without contacting the server.
- **N8.** `get_certificate` sends `username` (the client's own username) and `cert_username` (the target Andrew ID).
- **N9.** If the server replies `type == "error"` with `detail` exactly `"no certificate for that user"`, the UI shows "no certificate for that user" as an ordinary outcome, not a crash. Any other error reply, connection failure, or malformed response is reported as an error with a clear message.
- **N10.** For an oversized send, a connection reset is possible (spec §8). The pre-send size check (L2) prevents it, and a reset is still reported clearly if it occurs.

## 3. Input Validation

- **V1.** `username`: 1–32 characters from `A-Z a-z 0-9 _ . -`, case-sensitive.
- **V2.** `cert_username` (recipient, and the client's own ID when fetching its own certificate): 1–32 characters from `A-Z a-z 0-9 _ -` (**no dots**). A client username containing a dot cannot be used to fetch the client's own certificate, and the UI explains why.
- **V3.** Server host: a non-empty hostname, IPv4 address or IPv6 address. Port: integer 1–65535, default `8080`.
- **V4.** Validation runs before any connection is opened.

## 4. Size Limits (validated before sending)

- **L1.** The spec §8 limits are:
  - AES-GCM plaintext: at most **1,048,548** bytes (1 MiB − 28).
  - `.enc` file for `decrypt`: at most **1,048,576** bytes.
  - HMAC input file for `verify_hmac`: at most **1,048,576** bytes.
- **L2.** Over-limit files are refused client-side with an error that names the file, its size and the applicable limit. Empty (0-byte) files are allowed for AES-GCM and HMAC.

## 5. CA Information and Startup Self-Tests

- **C1.** `Pre_installed_CA_information.txt` is read from the **application directory** (not the current working directory). The client parses `p`, `alpha` and the PEM RSA public key, and requires a 2048-bit RSA key.
- **C2.** If the file is missing or unparsable, certificate-dependent operations are disabled and the UI reports the error.
- **C3.** Self-tests run at startup, using the spec §9 and §13.5 vectors:
  - `check_framing_vector()` — the `get_key` framing vector.
  - `check_aes_vector()` — the AES-GCM vector (`hello world`, fixed key and nonce, 39-byte output).
  - `check_hmac_vectors()` — the `hello world` and empty-file vectors.
  - `check_cert_vector()` — the §13.5 test certificate verifies, and a modified copy (any change to lines 1–4 or the divider) fails.
- **C4.** A failed self-test disables the affected operations and shows an explanation:
  - framing failure: all network operations;
  - AES-GCM failure: AES-GCM encrypt, and decrypt requests to the server;
  - HMAC failure: compute and verify;
  - certificate failure: certificate verification, and so El Gamal encrypt and decrypt.

## 6. Certificate Handling

- **K1.** Fetch and verify are one UI action (**Fetch & Verify Certificate**). Verification happens automatically after retrieval.
- **K2.** The certificate is saved to `Results/received/cert_<id>.txt`, **exactly as received** (binary mode, CRLF preserved, no newline translation). This applies to the recipient's and the user's own certificate.
- **K3.** Strict format (spec §13.1). Exactly six ASCII lines, each, including the last, terminated by CRLF. The line labels are exact:
  - `prime number basis = `
  - `primitive element = `
  - `username = `
  - `user public key = `
  - line 5: exactly 40 hyphens;
  - line 6: the signature, standard Base64 with strict decoding, decoding to exactly 256 bytes.

  Other format rules:
  - No blank lines and no bytes after the final CRLF.
  - Integers are plain decimal, with no sign, spaces or leading zeros.
  - The username matches `[A-Za-z0-9_-]+`.
- **K4.** Verification checks, in this order, with rejection on any failure:
  1. Format (K3).
  2. RSA-PSS signature: SHA-256, MGF1-SHA-256, salt length 32, using the pre-installed CA key. The signed data is lines 1–5, each followed by CRLF, **including the divider line**. The signature line is excluded.
  3. The username line equals the requested username (case-sensitive).
  4. `p = 4294967291` and `alpha = 1000005`, and both equal the values in the CA file.
  5. The public key is an integer with `1 ≤ β ≤ p−1`.
- **K5.** A public key from an unverified or rejected certificate is **never** used. Encryption stays disabled until the recipient's certificate has verified successfully.
- **K6.** If `β == 1`, a security warning explains that El Gamal confidentiality is compromised, since `δ = 1` for every `b`. The key is still accepted, as the spec permits.
- **K7.** The UI distinguishes three outcomes: valid certificate, rejected certificate (with the failed check named), and processing error. A rejected certificate is not shown as a connection or application error.

## 7. Workflow 1 — El Gamal Encryption

- **E1.** Actions in the Certificate + El Gamal workflow: **Fetch & Verify Certificate**, **Encrypt AES Key**, **Decrypt El Gamal Key**.
- **E2.** The recipient username has its own field, separate from the client's username. The recipient may equal the client's own username.
- **E3.** **Encrypt AES Key** is enabled only after the recipient's certificate verified in the current session.
- **E4.** **Encrypt AES Key** supports two key sources, chosen with a selector. In both cases the key to encrypt is a 256-bit AES key held as its 44-character standard Base64 text.
  - **Generate a new key** (default): a random 256-bit key from `secrets.token_bytes(32)`.
  - **Use an existing key**: the user selects a Base64 key file from disk. It must be standard, canonical, `=`-padded Base64 that decodes to exactly 32 bytes (surrounding whitespace is trimmed, as for `.key` files in A6). Otherwise the action is refused with a clear message and nothing is written. The file is read once and is never modified.
  - In both cases the original key is written, exactly 44 characters with **no trailing newline**, to `Results/outputs/<cert_username>_original_aes.key`, where `<cert_username>` is the recipient's username from the verified certificate (E5).
  - The chosen key source never changes the encryption itself: E6 is applied unchanged to the 44-character Base64 text.
- **E5.** Extract `(p, α, β)` from the verified certificate.
- **E6.** Encrypt the 44-character Base64 string in **11 groups of 4 characters**. For each group:
  - Interpret the 4 characters as a 32-bit unsigned big-endian integer `x`, and validate `0 ≤ x < p` before encryption.
  - Choose a fresh `b ∈ {1,…,p−1}` using `secrets.randbelow(p−1) + 1` (or `random.SystemRandom().randint(1, p−1)`). Never use a seeded `random`.
  - Compute `sigma = α^b mod p`, `δ = β^b mod p`, `y2 = δ·x mod p`.
  - Write `sigma` then `y2`, each as a 4-byte big-endian unsigned integer (8 bytes), then Base64-encode to 12 characters.
- **E7.** The output file is `Results/outputs/<cert_username>_encrypted_aes_key.txt`, with `<cert_username>` as in E4. It has exactly 11 lines, in order, each a 12-character Base64 string terminated by **CRLF**, and no other content.
- **E8.** Encryption is aborted and reported if certificate verification has failed.
- **E9.** Neither `b`, the shared secret `δ`, nor the AES key is printed or logged.
- **E10.** The two El Gamal outputs (`<cert_username>_original_aes.key` and `<cert_username>_encrypted_aes_key.txt`) are written as one group (F4), key file first. If a file with either name already exists, the user confirms the overwrite first (F5).

## 8. Workflow 1 — Receive / Decrypt

- **D1.** Decrypt controls sit in a **Receive / Decrypt** section within this workflow. Fetching the user's own certificate uses the client's existing username field, validated against the stricter `cert_username` rules (V2). There is no third username field.
- **D2.** Inputs:
  - an 11-line ciphertext file, chosen via a file dialog, typically from `Results/received/`;
  - `p` from the CA file;
  - the private exponent `a`, loaded from a user-selected file such as `private_key.txt`.
- **D3.** `a` is a decimal integer in a plain-text file, whitespace-trimmed, with `1 ≤ a ≤ p−1`. The application must **never generate, modify or overwrite** the user's `private_key.txt` or `public_key.txt`. `a` is never hard-coded, displayed, logged, transmitted or committed.
- **D4.** Own-certificate gating:
  - The own certificate (`Results/received/cert_<ownid>.txt`) must pass the full K4 verification in the **current session**.
  - A previously saved copy may be reused, provided the signature and every K3/K4 check are revalidated. No unnecessary server request is made.
  - Additionally `pow(alpha, a, p) == β` must hold, with β taken from the verified own certificate. Otherwise `a` is rejected.
  - If any of this fails, **Decrypt El Gamal Key** is disabled and the UI explains why.
- **D5.** Ciphertext validation, before decrypting:
  - exactly 11 lines, CRLF-terminated;
  - a missing final CRLF on the last line is tolerated when reading a received file;
  - each line is 12 Base64 characters decoding to exactly 8 bytes;
  - split into `σ` (first 4 bytes) and `y₂` (last 4 bytes), big-endian unsigned;
  - `1 ≤ σ < p` and `0 ≤ y₂ < p`.

  Any deviation rejects the whole file with a clear message.
- **D6.** Per line, in order: `δ = σ^a mod p`, `δ⁻¹ = pow(δ, -1, p)`, `x = (δ⁻¹·y₂) mod p`, convert `x` to 4 ASCII characters (big-endian), append.
- **D7.** The result must be exactly 44 characters of valid Base64 (ending in `=`) that decode to a 32-byte AES key. Otherwise reject with a clear message.
- **D8.** The recovered Base64 AES key is **masked by default**. There are explicit **Reveal** and **Hide** actions, and it re-masks automatically after **30 s**. There is no clipboard-copy feature.
- **D9.** The recovered Base64 AES key may be saved, after overwrite confirmation, to `Results/outputs/aes_b64_<cert_username>.key`.
  - `<cert_username>` is the username from the user's own certificate that passed full K4 verification, and that was in use when the key was recovered. It is not read from a GUI field at save time. It is re-validated against the V2 `cert_username` rules before it is used in a path.
  - The file contains exactly the 44 characters of standard Base64 text, with no trailing newline and no other content. Before writing, the client checks that the data is 44 characters of canonical Base64 that decode to exactly 32 bytes, and refuses to write otherwise.
  - The Reveal / Hide behaviour of D8 and the overwrite confirmation of F5 are unchanged. The El Gamal decryption procedure (D4–D7) is unchanged.
  - This file is distinct from the AES-GCM `<name>.key` files of A5, which keep their own naming and are not affected.
- **D10.** Scope: this action belongs to the El Gamal workflow only. It is not wired into the AES-GCM or HMAC workflows and does not share their in-memory keys (S4). A saved recovered key file may be used by the user as an existing key in the other workflows only by selecting it explicitly.

## 9. Workflow 2 — AES-GCM

- **A1.** Actions: **Get New AES Key**, **Encrypt File**, **Decrypt File**. Encryption has two key-source options, chosen with a selector:
  - **Get New AES Key**: a key from the server using `get_key` (A2, A3).
  - **Load Existing AES Key**: the user selects a Base64 AES key file from disk (A2a).
- **A2.** **Get New AES Key** calls `get_key` and decodes the Base64 reply to 32 raw bytes. It is stored in an AES-specific in-memory field. It is available only when the server key source is selected.
- **A2a.** **Load Existing AES Key** uses a key file chosen with a standard file dialog. The file must be standard, canonical, `=`-padded Base64 text that decodes to exactly 32 bytes (surrounding whitespace is trimmed). It is read when **Encrypt File** runs, is never modified, and is not held after use. Because the key already exists on disk, it is not "single-use" and is not cleared. An invalid key file is refused with a clear message before anything is written.
- **A3.** A key obtained from the server is **single-use**. It is cleared after a successful encryption, and the user must request another explicitly. It is also cleared when the application closes. A failed write does not use up the key. Encrypting with an existing key file does not touch a server key that is being held.
- **A4.** **Encrypt File** requires a key from the selected source (a held server key, or a valid existing key file) and a selected input file. It:
  - reads the file in full (binary);
  - generates a fresh 12-byte nonce with `os.urandom(12)` on every call;
  - calls `AESGCM(key).encrypt(nonce, plaintext, None)` with no AAD;
  - writes `nonce(12) ‖ ciphertext(N) ‖ tag(16)`, N + 28 bytes in total.
- **A5.** The encrypted file is saved as `<name>.enc`, where `<name>` is the original filename including its extension (for example `report.txt.enc`), by default in `Results/outputs/`.
  - **Server key source:** `<name>.key` (for example `report.txt.key`) is written together with the `.enc` file in the same folder. The `.key` file holds the key as Base64 text with no trailing newline.
  - **Existing key source:** only `<name>.enc` is written. No new key file is created, because the key already exists on disk and the user's file is neither copied nor modified.
- **A6.** **Decrypt File** requires a selected `.enc` file and its `.key` file, both validated. The `.key` file decodes to 32 bytes. Whitespace is trimmed on read.
- **A7.** The `.enc` and `.key` pair is sent via the `decrypt` command. The plaintext reply is saved to `Results/outputs/`. The name is the original `.enc` name without `.enc`, with `_decrypted` added where needed to avoid collisions. The user can confirm or change the destination.
- **A8.** Encrypt and Decrypt are enabled only when their respective inputs are available: for Encrypt, the input file, the `.enc` output path, and either a held server key (server source) or a selected key file (existing source).

## 10. Workflow 3 — HMAC

- **H1.** Actions: **Get HMAC Key**, **Compute HMAC**, **Verify HMAC**.
- **H2.** **Get HMAC Key** calls `get_key`, decodes to 32 raw bytes, and stores the key in an HMAC-specific in-memory field. This field is single-use (cleared after successful use) and cleared on exit.
- **H3.** All HMAC code lives in a single function, `custom_hmac(key, data)`:
  - `Ki = bytes(k ^ 0x36 for k in key)`, `Ko = bytes(k ^ 0x5c for k in key)`, both 32 bytes, with **no block padding**.
  - `inner = hashlib.sha256(Ki + data).digest()`, `hmac = hashlib.sha256(Ko + inner).digest()`.
  - The result is 32 raw bytes, never `hexdigest()`.
- **H4.** **Compute HMAC** needs a held key and an input file. It writes `<name>.hmac` (Base64 of the 32-byte HMAC) and `<name>.hmackey` (Base64 of the key), both with no trailing newline. They are written together to `Results/outputs/`.
- **H5.** **Verify HMAC** uses the selected original file, `.hmac` file and `.hmackey` file. Before sending, the client validates that each of the `.hmac` and `.hmackey` files is Base64 decoding to exactly 32 bytes. It then sends them via `verify_hmac`. The server's `VERIFIED` or `FAILED` reply is authoritative.
- **H6.** The reply maps to exactly one state:
  - `VERIFIED` — the server replied `verify_result` with `result` `"VERIFIED"`.
  - `FAILED` — the server replied `verify_result` with `result` `"FAILED"`. This is a legitimate outcome and is **never** shown as an error dialog or an exception.
  - `ERROR` — the server replied `error`, the connection failed, the reply was malformed, or client-side validation failed.

  The three states are rendered visibly differently.

## 11. GUI and Operation Management

- **U1.** Tkinter `ttk` with a consistent built-in theme, readable spacing and a minimum window size.
- **U2.** Layout: a workflow selector (Certificate + El Gamal / AES-GCM / HMAC) with that workflow's separate action buttons (E1, A1, H1). There is no single ambiguous Start button.
- **U3.** Inputs: server host, port (default `8080`), client username, and, in the El Gamal workflow, a separate recipient username.
- **U4.** Browse controls select input files and output locations. They use standard OS file dialogs. Dialogs open in `Results/outputs/` or `Results/received/` as appropriate. Selected paths are displayed and can be changed before an action starts. Actions are enabled only when their required inputs exist and the relevant self-tests passed.
- **U5.** Network and crypto operations run in a worker thread. Results are marshalled back to the Tk main thread (for example via `after` and a queue). The GUI never blocks.
- **U6.** Only **one operation runs at a time**. While it runs:
  - conflicting actions and file controls are disabled;
  - an **indeterminate** progress bar shows in a fixed area at the bottom of the window.

  On completion or failure, controls return to the state implied by the available inputs, and the status area shows the outcome. A second action while one is active is ignored.
- **U7.** Closing the window during an operation is handled safely. The user is asked to confirm, worker results arriving afterwards are discarded, and in-memory keys are cleared.
- **U8.** The status area shows clear success, failure and error messages per workflow. It holds no persistent log. Messages never include private keys, `a`, `b`, shared secrets, AES or HMAC keys (except as allowed by D8), or sensitive request contents.

## 12. Files, I/O and Documentation

- **F1.** Folders `Results/outputs/` (generated files), `Results/received/` (externally received files) and `Results/tests/` (test reports, T5) are created if missing, relative to the application directory. The application creates the first two at startup, and the test runner creates `Results/tests/`.
- **F2.** Placement:
  - **Outputs:** `<cert_username>_original_aes.key` (the original AES key of the El Gamal workflow, E4), `<cert_username>_encrypted_aes_key.txt` (the El Gamal-encrypted AES key, E7), `aes_b64_<cert_username>.key` (the recovered El Gamal AES key, D9), `<name>.enc`, `<name>.key` (only for a server-obtained AES-GCM key, A5), `<name>.hmac`, `<name>.hmackey`, and decrypted plaintext files.
  - **Test results:** `Results/tests/test_results.txt` (T5).
  - **Received:** `cert_<id>.txt`, plus El Gamal ciphertext files received from others.
  - **Inputs:** `Pre_installed_CA_information.txt`, `private_key.txt` (user-selected), and the files the user chooses.
- **F3.** Use binary mode wherever bytes matter. Never alter line endings of certificates or CRLF output files.
- **F4.** Writes are safe and atomic (temp file then rename), so a failure leaves no partial file. File errors (permissions, locks, disk full, read errors) produce clear messages.
- **F5.** The client confirms before overwriting any file it is about to write. The confirmation happens on the UI thread before the worker starts.
- **F6.** `.gitignore` excludes `Results/outputs/`, `Results/received/`, key files (including `private_key.txt` and all `.key`, `.hmackey` and `aes_key_*` files) and private material. `Results/tests/` holds no secrets and is deliberately not ignored, so test reports can be committed. Key-bearing output files must stay local and must never be committed.
- **F7.** The README documents every input and output file listed in F2, with its name, purpose and format.

## 13. Security

- **S1.** The AES key, HMAC key, El Gamal shared secret, ephemeral exponent `b` and private exponent `a` are never printed or logged. They are written only where this document requires: `<name>.key`, `<name>.hmackey`, `<cert_username>_original_aes.key`, and `aes_b64_<cert_username>.key` (the recovered key, D9, written only after an explicit Save and an overwrite confirmation). The private exponent is never displayed, logged, transmitted or written.
- **S2.** A certificate's public key is never used before verification succeeds.
- **S3.** El Gamal randomness uses a cryptographically secure source only. The AES key uses `secrets`, and the AES-GCM nonce uses `os.urandom`.
- **S4.** AES and HMAC keys are held in separate in-memory fields with no code path that moves a key between workflows. The El Gamal workflow and the AES-GCM workflow never pass keys to each other in memory. The only way a key file from one workflow reaches another is the user explicitly selecting that file with a file dialog (E4 existing key, A2a). A key loaded this way is read only for that action. The HMAC workflow has no key-file input from either of them.

## 14. Testing

- **T1.** A `tests/` directory uses `unittest`.
- **T2.** The tests include:
  - vector tests for framing, AES-GCM, HMAC and the test certificate (valid, and rejected when modified);
  - El Gamal encrypt/decrypt round-trips;
  - strict certificate-format rejection cases;
  - ciphertext-file validation cases;
  - El Gamal encryption of a generated key and of an existing key file (E4): file names, contents, round trip, and refusal of invalid key files;
  - AES-GCM encryption with a server key and with a loaded key file (A1, A2a, A5): which files are written, that a held server key is left alone, and refusal of invalid key files;
  - saving the recovered key (D9): the file name uses the verified own certificate's username, the content is exactly 44 Base64 characters with no trailing newline that decode to 32 bytes, saving without a recovered key is refused, invalid in-memory data is not written, an existing file is not replaced without confirmation, and Reveal / Hide is unaffected;
  - size-limit and username validation cases;
  - the `FAILED` vs `ERROR` distinction;
  - reply-hardening cases (N5).
- **T3.** A local fake server on `127.0.0.1` speaks the spec §3 protocol for `get_key`, `decrypt`, `verify_hmac` and `get_certificate`. It also covers the `no certificate for that user` error and malformed replies. Because a fake server only proves agreement with the client, the spec vectors remain the correctness check.
- **T4.** The README explains how to run the tests.
- **T5.** Test results are saved automatically.
  - The project has a `Results/tests/` directory, created if missing (F1).
  - Running the tests with the project's test runner (`python -m tests`) saves a human-readable report to `Results/tests/test_results.txt`, replacing the previous one. The report is written whether the tests pass or fail.
  - The report contains the run date and time, Python, `cryptography` and platform versions, the command and duration, a summary (total, passed, failed, errors, skipped, and an overall PASSED/FAILED), one line per test grouped by test module with its outcome and time, and the full detail of every failure and error.
  - The report holds test names and outcomes only. It never contains secrets other than the throw-away values that the tests themselves generate.
  - Skipped tests (for example GUI tests when no display exists) are listed with their reason, not hidden.
  - The runner's exit status is non-zero if any test fails.
  - The report writer is itself tested.

## 15. Edge Cases Explicitly Covered

- A 4-character Base64 group is always ASCII, so `x < 0x7B000000 < p`. The `0 ≤ x < p` check (E6) is kept as an assertion.
- A recovered `x` that does not produce valid ASCII Base64 characters, or a final string that fails D7, is rejected.
- `β = 1` is accepted with a warning (K6).
- A dotted client username blocks own-certificate fetch with an explanatory message (V2).
- Recipient equal to own username is allowed (E2).
- Zero-byte files are supported for AES-GCM and HMAC.
- A mid-operation window close (U7) and a second action during an operation (U6) are handled safely.
