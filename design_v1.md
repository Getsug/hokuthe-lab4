# Design v1 — El Gamal / AES-GCM / HMAC Client

Implements `requirements_v2.md`. The protocol authority is `crypto_message_spec_v3.md`. Requirement IDs (G1, N5, K4, …) refer to `requirements_v2.md`.
Status: **proposal, nothing implemented.**

**Revision 2 (storage hardening).** The review found that two successive `os.replace()` calls are not atomic as a pair, and that the first draft's rollback ("remove the first file if the second fails") could delete a user's existing file. §3.6 is rewritten as a transactional writer with backups and rollback, and §3.1, §3.8, §4, §5, §6, §7 and §9 are updated to match. Changes elsewhere are limited to what that requires. `requirements_v1.md` and `requirements_v2.md` are untouched.

## 1. Goals and Approach

- One deliverable, `elgamal_client.py`, organised in strictly layered sections. Crypto, protocol and storage code is pure Python with no Tk dependency, so it can be unit-tested without a display.
- The GUI is a thin layer. It collects inputs, runs a **plan → confirm → execute** sequence, and renders outcomes.
- Every security rule (verify before use, no key reuse, no secret logging) is enforced in the service layer, not left to the GUI.

## 2. File Layout

```
elgamal_client.py              # the application (single file, sections below)
requirements.txt               # cryptography==<pinned>
README.md
tests/
    __init__.py
    fake_server.py             # threaded 127.0.0.1 server speaking spec §3
    test_vectors.py            # framing, AES-GCM, HMAC, test certificate
    test_certificate.py        # strict-format + each K4 check
    test_elgamal.py            # round trips, range checks, ciphertext validation
    test_protocol.py           # framing, reply hardening, FAILED vs ERROR
    test_services.py           # workflows against the fake server
    test_storage.py            # atomic writes, overwrite planning, CRLF preservation
    test_key_sources.py        # El Gamal generated / existing key, AES-GCM server key / key file
    test_gui.py                # enable/disable logic and a Tk-driven smoke test of each workflow
    test_report.py             # the saved test report
    run_tests.py  __main__.py  # runner: `python -m tests` saves Results/tests/test_results.txt
Results/outputs/  Results/received/  Results/tests/   # created at runtime
```

Tests import `elgamal_client` directly. The file never starts Tk at import time (the `main()` guard).

## 3. Layers inside `elgamal_client.py`

Top to bottom. A layer may only call layers above it.

### 3.1 Constants and errors
- Constants: `BASE_DIR = Path(__file__).resolve().parent`, `OUT_DIR`, `RECV_DIR`, `CA_FILE`, `MAX_HEADER = 1000`, `MAX_PAYLOAD = 1_048_576`, `MAX_PLAINTEXT = MAX_PAYLOAD - 28`, `MAX_CERT_REPLY = 4096`, `CONNECT_TIMEOUT = 10`, `READ_TIMEOUT = 30`, `DEFAULT_PORT = 8080`.
- Exception hierarchy under `ClientError`:
  - `ValidationError` — client-side input (V1–V4, L1–L2).
  - `NetworkError` — connect, timeout, reset, truncated.
  - `ProtocolError` — malformed or unexpected reply (N5).
  - `ServerError(detail)` — `type == "error"`. `NoCertificateError` is a subclass, matched on the exact detail string.
  - `CertificateRejected(failed_check, message)` — a **verification outcome**, not a program fault.
  - `FileError` — I/O. Its subclass `PartialWriteError(backup_paths)` is raised only when a multi-file write failed **and** rollback could not fully complete. It carries the exact paths of the preserved originals so the message can tell the user where to find them (§3.6).
  - `SelfTestError` — feature disabled.
- `HmacOutcome` enum: `VERIFIED`, `FAILED`, `ERROR`. Only `VERIFIED` and `FAILED` come from a well-formed `verify_result`. Everything else maps to `ERROR` (H6).

### 3.2 Input validation (pure functions)
`validate_username`, `validate_cert_username`, `validate_host`, `validate_port`, `check_size(path, limit, what)`. Each raises `ValidationError` with the offending value named, except that size errors name the file, size and limit (L2).

### 3.3 Crypto primitives (pure, no I/O)
- `custom_hmac(key: bytes, data: bytes) -> bytes` — single function, `hashlib.sha256`, per H3.
- `aes_gcm_encrypt(key, plaintext, nonce=None) -> bytes` (`nonce` injectable for the vector test only; defaults to `os.urandom(12)`), returning `nonce ‖ ct ‖ tag`.
- El Gamal:
  - `elgamal_encrypt_key(b64_key: bytes(44), p, alpha, beta) -> list[bytes]` (11 × 12-char lines);
  - `elgamal_decrypt_lines(lines, p, a) -> bytes(44)`;
  - `parse_ciphertext_file(raw: bytes, p) -> list[(σ, y₂)]` (D5);
  - helpers `group_to_int`, `int_to_group`.
- `b` is drawn inside the per-group loop with `secrets.randbelow(p-1) + 1` and is never stored or returned.

### 3.4 Certificate module
- `CaInfo` dataclass `(p, alpha, public_key)` and `load_ca_info(path) -> CaInfo` (C1). It checks for a 2048-bit RSA key and raises on any parse problem.
- `Certificate` dataclass `(p, alpha, username, pubkey, raw)`.
- `parse_certificate(raw: bytes) -> Certificate` enforces K3 and raises `CertificateRejected("format", …)`.
- `verify_certificate(raw, expected_username, ca: CaInfo) -> Certificate` runs the K4 checks **in order** and raises `CertificateRejected` naming the failed step. The signed data is built as `b"".join(line + b"\r\n" for line in lines[:5])`.
- The only way to obtain the El Gamal public key is the `Certificate` returned by `verify_certificate`. No function accepts raw `β` from unverified data (K5, S2).
- `beta_is_weak(cert)` returns `beta == 1` for the K6 warning.

### 3.5 Protocol layer
- `recv_exact(sock, n)`; `send_message(sock, header, payload)`; `read_reply(sock, max_payload)`.
- `exchange(host, port, header, payload=b"", max_reply_payload) -> (reply_header, data)`:
  - `socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)`, then `settimeout(READ_TIMEOUT)`. This also covers IPv6.
  - Builds the header with compact JSON and `payload_len` set from `len(payload)`, and checks the header encodes to ≤ 1000 **bytes**.
  - Maps `socket.timeout`, `OSError` and `ConnectionError` to `NetworkError`.
  - Enforces every N5 rule before returning.
- Typed command wrappers:
  - `cmd_get_key`;
  - `cmd_decrypt`;
  - `cmd_verify_hmac` → `HmacOutcome`;
  - `cmd_get_certificate`.

  Each checks the expected reply type, raises `ServerError` / `NoCertificateError` on `error`, and applies the per-command payload cap.

### 3.6 Storage layer
#### Guarantees and limits

What can and cannot be promised, stated first so the design is not oversold:

- **Single file:** `os.replace()` of a temp file in the same directory is atomic on NTFS and POSIX. A reader sees the whole old file or the whole new file, and a failure leaves the old file untouched.
- **Several files:** no filesystem call replaces two files atomically. The design instead guarantees that **after any failure that raises an exception, every pre-existing user file is back to its exact original bytes, or its original is preserved at a path reported to the user.** No code path deletes or truncates an existing user file except by successfully replacing it as part of a completed write.
- **Not guaranteed:** a hard crash, power loss or `kill` between two replaces. That can leave a mixed state (new first file, old second file). §3.6.5 explains how recovery is still possible, and why a journal was not chosen.

#### 3.6.1 Single-file write: `write_file(path, data, *, approved_overwrite)`

1. **Preflight:** the parent directory exists (create `Results/…` if missing). The target is not a directory or symlink. If the target exists and is not in `approved_overwrite` (the set the UI confirmed), refuse with `FileError("target appeared after confirmation")`. This closes the gap between the UI-thread confirmation and the worker.
2. **Stage:** `tempfile.mkstemp(dir=target.parent, prefix="." + target.name + ".", suffix=".tmp")`, write the bytes in binary mode, `flush()`, `os.fsync()`, close. Same directory means same volume, so the rename cannot cross devices.
3. **Commit:** `os.replace(temp, target)`. On Windows this can fail transiently with `PermissionError` (antivirus, indexer, or the file open elsewhere), so retry up to 3 times with 50 ms pauses, then fail.
4. **On any failure:** delete **only the temp file this call created** (its exact name is held in a local). The target is never touched before step 3, so it is unchanged.

#### 3.6.2 Multi-file write: `write_files_transactional(items, *, approved_overwrite)`

`items` is an ordered list of `(path, data)`. It is used for every output group that must stay consistent:

| Group | Files (written in this order) |
|---|---|
| AES-GCM encrypt | `<name>.key`, then `<name>.enc` |
| HMAC compute | `<name>.hmackey`, then `<name>.hmac` |
| El Gamal encrypt | `<id>_original_aes.key`, then `<id>_encrypted_aes_key.txt` |

Algorithm:

- **Phase 0, preflight (changes nothing):** reject duplicate target paths, directories, symlinks and unapproved existing targets, as in 3.6.1. Check that every parent directory is writable by creating it where required.
- **Phase 1, stage:** write and fsync a temp file for **every** item, as in 3.6.1 step 2. If any fails, delete the temps created so far and stop. No target has been touched.
- **Phase 2, back up (copy, not move):** for each target that already exists, copy its bytes to a unique backup `.<name>.<token>.bak` in the same directory (`shutil.copyfile`, then fsync). The original **stays in place**. If any copy fails, delete the backups and temps created so far and stop. Every original is still intact.
- **Phase 3, commit:** for each item in order, `os.replace(temp, target)` with the retry from 3.6.1. After each success, record the target in a `replaced` list.
- **On failure at item *k*:** roll back in **reverse** order over the `replaced` list:
  - target that had a backup → `os.replace(backup, target)`, which restores the original bytes;
  - target that did not exist before → remove it. Removing is safe because the writer created it moments ago in this very call (it did not exist at Phase 0, and Phase 3 just wrote it).
  
  Then delete the remaining temps. Delete a backup **only after its restore succeeded**.
- **If a rollback step itself fails:** stop deleting anything. Keep every backup and unreplaced temp, and raise `PartialWriteError` listing the preserved original paths and which targets are in the new state. The UI shows this verbatim.
- **Phase 4, cleanup after full success:** delete the backups and report. A backup that cannot be deleted is left in place and mentioned in a status note ("leftover backup …"). A stray `.bak` is harmless and is never treated as an error.

**Why copy-backup rather than rename-aside.** Renaming the original away and renaming the new file in leaves a moment where the target does not exist, and a crash then loses the visible file. With a copy, the original stays in place until the atomic `os.replace` swaps it, so there is never a moment without a file at the target path.

**Why this write order.** For a new key pair, the key file goes first. If a crash happens between the two replaces, the worst result is an orphan key with no ciphertext, which is obviously incomplete and harmless. The opposite order could leave a valid-looking `.enc` whose key was never saved, which is undecryptable and easy to mistake for good data.

#### 3.6.3 Other writes and received files

- Independent single files (`aes_b64_<cert_username>.key`, the decrypted AES-GCM plaintext) use `write_file`.
- **Certificates are verified in memory before they are saved.** The raw bytes from the server are checked first, and only a certificate that passes is written to `Results/received/cert_<id>.txt` with `write_file`, byte for byte. A rejected certificate never replaces an existing saved one. Otherwise a wrong or malicious reply could overwrite a good saved own certificate (D4). This refines the order in v2 K1/K2 ("saved exactly as received") without changing the byte-exactness rule. See decision 9 in §9.

#### 3.6.4 Housekeeping

- **Names:** temps are `.<name>.<token>.tmp` and backups `.<name>.<token>.bak`, where `token = secrets.token_hex(4)`. The tokens avoid collisions with user files and with concurrent runs.
- **Secrets on disk:** temps and backups can contain keys, because they are copies of `.key`, `.hmackey` and `aes_key_*` files. They live in `Results/outputs/` or `Results/received/`, which are git-ignored, and `*.tmp` and `*.bak` are added to the ignore rules. They normally exist only for milliseconds.
- **Startup notice, never auto-delete:** at startup the app scans `Results/` for names matching those two patterns. If any exist (the remains of a crash), it shows a status notice listing them and does nothing else. It never deletes a file it did not create in the current call.
- **Test seam:** the writer calls `os.replace` and `os.fsync` through module-level names so tests can inject a failure at the *n*th call.

#### 3.6.5 Alternatives considered and trade-offs

| Option | Effect | Verdict |
|---|---|---|
| **A. Two plain `os.replace` calls** (first draft) | Second failure leaves a new first file and an old second one. The "remove the first" fix would delete a user file that existed before. | Rejected. Unsafe. |
| **B. Stage everything, copy-backup existing targets, replace in order, restore on failure** | Every exception path restores or preserves all originals. Cost: up to one extra copy per existing target (files are ≤ 1 MiB) and extra code. A crash mid-commit can still leave a mixed state, but the originals' backups survive on disk and are reported at next startup. | **Chosen.** |
| **C. Write-ahead journal (manifest file) plus startup recovery** | Would also repair hard crashes automatically by rolling forward or back. Cost: a second persistent file format, recovery logic that itself needs testing, and more ways to get it wrong, for at most two small files. | Rejected as disproportionate. It is the natural upgrade if crash safety becomes a requirement. |
| **D. Rename-aside backups** | Cheaper than copies, but creates a window where the target path does not exist. | Rejected. |
| **E. Combine key and ciphertext into one file** | Would be truly atomic. But the spec fixes the `.enc` and `.key` conventions for interoperability (v3 §5, §6), so this is not allowed. | Rejected. |

**Residual risk, stated plainly.** If the process is killed, or the machine loses power, exactly between two `os.replace` calls of a group, the folder can hold a new first file and an old second file for a name that previously existed. For a *fresh* file name there is nothing old, so the result is the orphan-key case above. The backups are kept until Phase 4, so nothing is lost, and the startup notice tells the user. This is a deliberate, documented limit, not a claim of crash atomicity.

#### 3.6.6 Remaining helpers
- `read_b64_key_file(path) -> bytes` (strip whitespace, strict Base64, require 32 bytes).
- `OutputPlan` dataclass: `paths: list[Path]` plus `existing() -> list[Path]`. It is built on the UI thread so the overwrite confirmation (F5) happens before any worker starts. `approved_overwrite = set(existing())` is passed to the writer once the user confirms.
- Path helpers: `default_output_path`, `unique_decrypted_name` (adds `_decrypted`, then a counter, where needed).

### 3.7 Self-tests
`check_framing_vector()`, `check_aes_vector()`, `check_hmac_vectors()`, `check_cert_vector()`. The test certificate and its modified copy are embedded as constants.

`run_self_tests() -> SelfTestReport` maps each test to the capabilities it gates (C4):

| Failed test | Disables |
|---|---|
| framing | all network operations |
| AES-GCM | AES encrypt, AES decrypt |
| HMAC | compute, verify |
| certificate (or CA file load error) | fetch & verify, El Gamal encrypt, El Gamal decrypt |

### 3.8 Service layer (no Tk)
A `Session` object holds in-memory state:

- `connection` — the current host, port and username (set per action from the GUI fields, never stored on disk).
- `aes_key` and `hmac_key` — separate `KeyHolder` instances. A holder has `set`, `peek` (returns a copy without clearing), `clear`, and `present`. A workflow `peek`s the key, does its work and its writes, and calls `clear` only after everything succeeded (decision 12).
- `recipient_cert`, `own_cert` — verified `Certificate` objects with their verification time.
- `private_a` — loaded and validated, never displayed. Cleared on exit.
- `recovered_key_b64` and `recovered_owner` — the recovered key (held for masked display and for saving) and the username of the verified own certificate that was in use when it was recovered. They are set together, only after a successful decryption, and cleared together on exit. `recovered_owner` is not read from a GUI field, so changing the username field or the own certificate afterwards cannot change the name of the saved file.

Workflow functions take plain values and return result dataclasses:

- `fetch_and_verify_certificate(session, cert_username, role)` — fetch (or reuse a saved own certificate and **fully revalidate** it, D4), **verify the raw bytes in memory first**, then save them byte for byte to `Results/received/` with `write_file` only if they verified (§3.6.3), and store the `Certificate` in the session.
- `encrypt_aes_key_for_recipient(session, recipient_id, approved, key_file=None)` — requires `recipient_cert`. The key is either freshly generated (`key_file` is `None`) or read from an existing Base64 key file (`read_b64_key_file`: strict, canonical, 32 bytes, validated before anything is written). Either way the Base64 text of the key goes through the unchanged El Gamal routine. It then writes `<id>_original_aes.key` and `<id>_encrypted_aes_key.txt` as one group, with the paths from `elgamal_output_paths()`, which validates `<id>` against the `cert_username` rules so a name can never form a path outside `Results/outputs/`.
- `decrypt_elgamal_key(session, ciphertext_path, private_key_path)` — requires `own_cert`, loads `a`, checks `pow(alpha, a, p) == β`, validates the ciphertext, decrypts, and returns the masked recovered key. The decryption algorithm is unchanged. On success it also records `recovered_owner = own_cert.username`.
- `recovered_key_path(session)` and `save_recovered_key(session, approved)` — the path is `Results/outputs/aes_b64_<recovered_owner>.key`, with the owner re-validated against the `cert_username` rules before use in a path. Saving refuses when there is no recovered key. Before writing, the data is checked to be 44 characters of canonical Base64 that decode to exactly 32 bytes. It is then written with `write_file` as exactly those 44 bytes (no newline), so an existing file is only replaced when the overwrite was confirmed.
- `get_aes_key`, `encrypt_file(session, input, enc_path, approved, key_file=None)`, `decrypt_file` for AES-GCM. With a server key, `encrypt_file` `peek`s the held key, writes `<name>.key` and `<name>.enc` as a group, and clears the key afterwards. With `key_file` it reads the key from that file, writes only `<name>.enc` with `write_file`, and does not touch the held key, because the key already exists on disk and is neither copied nor modified.
- `get_hmac_key`, `compute_hmac_files`, `verify_hmac_files` for HMAC.

Each function checks the self-test report and its preconditions, and raises `SelfTestError` / `ValidationError` instead of running on bad state.

### 3.9 GUI layer

**Window structure**
```
+---------------------------------------------------------+
| Connection: Host [____] Port [8080] Username [____]     |
+---------------------------------------------------------+
| ttk.Notebook (the operation selector)                   |
|  [Certificate + El Gamal] [AES-GCM] [HMAC]              |
|  ...workflow panel...                                   |
+---------------------------------------------------------+
| Status area (read-only Text)                            |
| [ indeterminate progress bar ]   (fixed bottom area)    |
+---------------------------------------------------------+
```

**Workflow panels**
- *Certificate + El Gamal:*
  - Recipient field and **Fetch & Verify Certificate**, with a result indicator (valid / rejected / error).
  - A key-source selector (generate a new key, or use an existing Base64 key file with a Browse row) and **Encrypt AES Key**. The recipient's certificate must still be verified first.
  - A **Receive / Decrypt** frame: **Fetch & Verify Own Certificate** (uses the connection username, validated as a `cert_username`), ciphertext file Browse, private key file Browse, **Decrypt El Gamal Key**, a masked key field with **Reveal / Hide**, and an optional **Save recovered key** button. The button's overwrite plan uses the same `recovered_key_path()` as the service, so the confirmation names the file that will really be written. Reveal / Hide is unchanged.
- *AES-GCM:* a key-source selector with **Get New AES Key** (server) or **Load Existing AES Key** (Browse for a Base64 key file); Get New AES Key is disabled when the file source is selected. Then input file Browse, output path field with Browse, **Encrypt File**, `.enc` Browse, `.key` Browse, decrypted output path with Browse, **Decrypt File**.
- *HMAC:* **Get HMAC Key**, input file Browse, **Compute HMAC**, `.hmac` and `.hmackey` Browse, **Verify HMAC**, and a three-state result label.

**Control state.** A single function, `refresh_controls()`, derives every widget's enabled state from `(busy, self-test report, session state, field contents)`. It is called after every state change, so enablement rules live in one place.

**Operation lifecycle (U5–U7), the only way work starts:**
1. **UI thread, plan.** Validate inputs (V1–V4, L1–L2) and build the `OutputPlan`. On a validation error, show it in the status area, with no connection opened.
2. **UI thread, confirm.** If any planned file exists, ask for overwrite confirmation. Cancelling stops here with nothing written.
3. **Start worker.** Set `busy = True`, disable conflicting controls, start the progress bar, and launch one `threading.Thread(daemon=True)` running the service function.
4. **Worker.** Runs with a snapshot of its inputs and never touches Tk. It puts exactly one `Outcome` (result or exception) on a `queue.Queue`.
5. **UI thread, poll.** `root.after(50, poll)` drains the queue and renders the outcome:
   - success;
   - `CertificateRejected` as an amber "rejected" message that names the failed check;
   - `HmacOutcome.FAILED` as a distinct non-error state;
   - everything else as an error.

   It then sets `busy = False`, stops the progress bar, and calls `refresh_controls()`.
6. **Close.** `WM_DELETE_WINDOW` asks for confirmation if busy. It then clears all keys, sets a `closing` flag so late results are discarded, and destroys the window. The worker is a daemon thread, so it cannot keep the process alive.

**Reveal / Hide.** The recovered key is stored in the `Session` and shown as `•` characters. Reveal swaps the display text and schedules `after(30000, hide)`. Hide, a new decryption, and window close each cancel the pending timer.

**Dialogs.** Standard `tkinter.filedialog` calls with `initialdir` set to `Results/outputs/` or `Results/received/` as appropriate. Output path fields are pre-filled with default names. Tk's own overwrite prompt is disabled and replaced by our single confirmation (step 2).

## 4. Key Data Flows

**El Gamal encryption.**
fetch → `verify_certificate` on the raw bytes in memory → save the verified bytes to `Results/received/cert_<id>.txt` (a rejected certificate is not saved) → (warn if β = 1) → Encrypt AES Key → key = `secrets.token_bytes(32)`, or the validated contents of the chosen key file → Base64 → 11 × encrypt with fresh `b` (all in memory) → write `<id>_original_aes.key` + `<id>_encrypted_aes_key.txt` (CRLF) with `write_files_transactional`.

**El Gamal decryption.**
own cert (reuse saved copy after a full revalidation, or fetch) → load `a` → check `pow(α, a, p) == β` → parse and validate the ciphertext → 11 × decrypt → 44-char Base64 check → 32-byte key → masked display.

**AES-GCM.**
Source A, server: Get New AES Key (`aes_key` holder) → Encrypt File `peek`s the key → encrypt in memory → write `.key` then `.enc` with `write_files_transactional` (the key is cleared only after the write succeeds, so a failed write does not waste it). Source B, key file: Load Existing AES Key (path only) → Encrypt File reads and validates the file → encrypts in memory → writes only `<name>.enc`. Decrypt File sends the key from the `.key` file and the `.enc` payload, then saves the plaintext.

**HMAC.**
Get HMAC Key → Compute HMAC `peek`s the key → `custom_hmac` in memory → write `.hmackey` then `.hmac` with `write_files_transactional` (key cleared only after success). Verify HMAC reads the file, `.hmac` and `.hmackey` → `verify_hmac` → `VERIFIED` / `FAILED` / `ERROR`.

## 5. Security Design

- **Secrets in memory.** Keys are held as `bytearray` in `KeyHolder`. `clear` zeroes them on a best-effort basis (CPython may have made copies, and this is not a guarantee).
- **No secret output.** Status messages are built from fixed templates plus non-secret fields (file names, sizes, outcome names). A test asserts that known secret values never appear in any status text.
- **No unverified key use.** `Certificate` objects exist only after full verification, and the encryption function accepts only a `Certificate`.
- **Separation.** The AES and HMAC holders are distinct objects, and no function accepts a key from a different workflow's holder.
- **Parsing.** Strict, fail-closed parsing for certificates, ciphertext files and key files. There is no lenient mode, except the permitted tolerance of a missing final CRLF in a received ciphertext file (D5).
- **`.gitignore`.** Verify and extend it to cover `Results/outputs/`, `Results/received/`, `*.key`, `*.hmackey`, `aes_key_*`, `private_key.txt`, and the writer's `*.tmp` and `*.bak` names (F6).
- **File safety.** No failure path deletes or truncates an existing user file. The writer deletes only temp files and backups that it created in the current call, and only after the data they protect is safe (§3.6). The user's `private_key.txt` and `public_key.txt` are only ever read.

## 6. Error and Outcome Mapping

| Situation | Exception / outcome | UI rendering |
|---|---|---|
| Bad input, over-size file | `ValidationError` | error, no network call |
| `no certificate for that user` | `NoCertificateError` | informational |
| Other `error` reply | `ServerError` | error |
| Timeout, reset, truncated reply | `NetworkError` | error |
| Bad header, wrong type, oversize reply | `ProtocolError` | error |
| Certificate check fails | `CertificateRejected` | "rejected" (not error), names the failed check |
| `verify_result` `VERIFIED` | `HmacOutcome.VERIFIED` | success |
| `verify_result` `FAILED` | `HmacOutcome.FAILED` | distinct "failed" state, no error dialog |
| Self-test failed | `SelfTestError` | explanation next to the disabled control |
| File I/O problem, all originals intact | `FileError` | error, "no files were changed" |
| Multi-file write failed and rollback incomplete | `PartialWriteError` | error that lists the preserved original paths and which files are in the new state |

## 7. Testing Strategy

- **Vectors (no network):** framing hex, AES-GCM 39-byte file, both HMAC vectors, test certificate verifies, modified certificate fails (each of lines 1–4 and the divider).
- **Certificate:** each K3 format violation, each K4 check failing in isolation (using a locally generated CA key and certificates for cases the real CA cannot produce), and a CRLF → LF conversion failing.
- **El Gamal:** encrypt/decrypt round trip; distinct `σ` across the 11 lines; every ciphertext-validation rule; wrong `a` rejected; `x < p` assertion; and decryption of a known fixed ciphertext.
- **Protocol / fake server:** a happy path for all four commands; the `no certificate` error; malformed headers; oversize reply `payload_len`; truncated reads; a slow server for the timeout; `FAILED` vs `error`.
- **Services:** gating (no encrypt before verification, no decrypt without own cert or with mismatched `a`), single-use key clearing, and refusal when a self-test fails.
- **Storage** (failures injected through the `os.replace` / `os.fsync` seam, in a temp directory):
  - single write: a failure at stage, fsync or replace leaves the existing target byte-identical and no temp file behind;
  - group write, failure at **every** step (stage 1 and 2, backup of each target, replace 1 and replace 2): each existing original is byte-identical afterwards, no new file exists where none existed before, and no temp or backup is left;
  - group write where **rollback itself fails**: nothing is deleted, `PartialWriteError` lists the preserved backups, and the backup bytes equal the originals;
  - a group write over existing files succeeds and leaves no `.tmp` or `.bak`;
  - a target that appears after confirmation is refused without being touched;
  - duplicate targets, directory targets and symlink targets are refused in preflight;
  - a leftover `.bak` that cannot be deleted produces a note, not an error;
  - the startup scan reports stray `.tmp`/`.bak` names and deletes nothing;
  - CRLF and binary bytes are preserved exactly, and overwrite planning is correct;
  - a rejected certificate does not replace an existing saved certificate.
- **Key sources:** generated and existing keys for El Gamal (names, exact 44-byte content, round trip, input file never modified, invalid files refused with nothing written, overwrite confirmation on either output); AES-GCM with a server key (writes `.key` and `.enc`) and with a key file (writes only `.enc`, held key untouched, no network needed, reusable, invalid files refused); the HMAC functions have no key-file parameter.
- **Saved test report:** the runner is tested with a throw-away suite (pass, fail, error, skip, failing subtest) in a temp folder: the folder is created, every report section and the skip reason and failure detail are present, a failing subtest counts as one failed test, a second run replaces the first, and the overall PASSED/FAILED line is right.
- The GUI is covered by `refresh_controls()` unit tests (pure function over a state object) and a manual checklist in the README, since automated Tk testing is fragile.

## 8. Implementation Order

1. Constants, errors, validation, storage helpers, with their tests.
2. Crypto primitives and the vector self-tests.
3. Certificate module, tested against the §13.5 certificate.
4. Protocol layer, fake server and protocol tests.
5. Service layer, with service tests.
6. GUI shell: layout, `refresh_controls()`, worker/queue lifecycle.
7. Wire each workflow panel; manual run-through against the fake server, then the real server.
8. README, `requirements.txt`, `.gitignore` check.

## 9. Design Decisions for Approval

1. **Single file plus a `tests/` directory.** The deliverable stays one file, while tests import it. The cost is that the file is long, so it is divided into the labelled sections above.
2. **`ttk.Notebook` tabs as the "operation selector".** The alternative is a combobox that swaps frames.
3. **Plan → confirm → execute.** Overwrite confirmation happens before the worker starts, and Tk's own overwrite prompt is turned off.
4. **Multi-file writes are transactional, not atomic** (revised). Stage temps, copy-backup existing targets, replace in order, and restore on failure. No existing user file is ever deleted by a failure path, and a failed rollback preserves the backups and reports them (§3.6). A hard crash between two replaces is a documented residual risk. A write-ahead journal would remove it but is judged disproportionate for at most two small files.
5. **Saved own certificate reuse.** It is reused only after a full revalidation in the current session (Q7), with no server request.
6. **Best-effort key zeroing.** I won't claim memory wiping, since CPython can't guarantee it.
7. **Fake server runs in-process on a thread on an ephemeral port**, so tests need no external setup.
8. **Locally generated test CA** for negative certificate tests, in addition to the real §13.5 certificate.
9. **Verify a certificate before saving it** (new). A rejected certificate is not written, so it cannot overwrite a good saved one. This slightly refines the "save, then verify" order implied by v2 K1/K2. The saved bytes are still exactly what the server sent. If you prefer to keep rejected certificates for inspection, the alternative is saving them under a separate name such as `cert_<id>.rejected.txt`, which adds a file that v2 does not list.
10. **Group write order puts the key file first** (new), so a crash can only leave an obviously incomplete orphan key, never a valid-looking undecryptable `.enc`.
11. **Startup notice only for leftover `.tmp`/`.bak` files** (new). The app lists them and never deletes them.
12. **Keys are cleared only after the write succeeds** (new). A failed write does not consume the single-use key.
13. **Recovered key file is named from the certificate used for decryption** (new). The name is `aes_b64_<cert_username>.key`, taken from `recovered_owner` captured at decryption time. Trade-off: the name ends in `.key`, like the AES-GCM keys of the form `<name>.key`, so a file literally called `aes_b64_<id>` would collide. This is covered by the overwrite confirmation, and the `*.key` rule in `.gitignore` already keeps the file out of Git.
14. **El Gamal outputs use the recipient's certificate username** (new). `<cert_username>_original_aes.key` and `<cert_username>_encrypted_aes_key.txt` replace `aes_key_b64.txt` and `elgamal_encoded_<id>.txt`. The original key file is written for both key sources, so the folder always documents exactly which key was encrypted. Trade-off: with an existing key this creates a second copy of a key that is already on disk, so it is written with the same care as any key file (git-ignored, overwrite confirmation). If you re-encrypt from that very file, it is rewritten with identical content after the confirmation.
15. **An existing AES-GCM key file is not copied** (new). With "Load Existing AES Key" only `<name>.enc` is written, because a second key file would only duplicate a secret. The key file is not single-use and not cleared. Trade-off: the encrypted file and its key are not paired in one folder automatically, so the user keeps the key file they selected.
16. **Keys cross between workflows only as files the user selects** (new). The in-memory holders stay separate (S4). Loading a key file in the El Gamal or AES-GCM workflow is an explicit user action. The HMAC workflow gets no such input.
17. **Test reports are produced by a project runner** (new). `python -m tests` runs the suite and writes `Results/tests/test_results.txt` (replacing the previous one) whether the tests pass or fail. Plain `python -m unittest discover` still works but does not save a report, because the standard runner offers no hook that records every test's outcome. The report holds no secrets, and `Results/tests/` is deliberately not git-ignored (the `.gitignore` ignores only `Results/outputs/` and `Results/received/`), so the report can be committed.

## 10. Open Points

- The pinned `cryptography` version isn't chosen yet. I will check which version supports Python 3.14.7 when implementing, and I can't confirm it from here.
- Python 3.14.7 is taken from the requirements. I haven't checked that it is installed on this machine, and I'll check at implementation time.
- A live-server test needs your real server address and username, which I won't store. They are entered in the GUI at run time.
