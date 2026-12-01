# Project Chat Log

Summary of the work on the El Gamal / AES-GCM / HMAC client, in order. Protocol authority: `crypto_message_spec_v3.md`.

## 1. Requirements review
- Reviewed `requirements_v1.md` against the v3 spec and `Pre_installed_CA_information.txt` without changing it.
- Raised 30 questions in four groups: contradictions, workflow ambiguities, missing requirements, edge cases. Each came with a proposed default.
- Main contradictions found:
  - Output locations (sibling files vs `Results/`).
  - Certificates saved to `outputs/` although received from the server.
  - Key-display rules that clashed with files that must hold keys.
  - Duplicated requirements.

## 2. Decisions (your answers)
- Separate action buttons per workflow instead of one Start button.
- Certificates, including your own, go to `Results/received/cert_<id>.txt`, byte for byte.
- Single-use AES and HMAC keys, cleared after successful use.
- Own-certificate gating, plus the check `pow(alpha, a, p) == beta`. A saved own certificate may be reused only after full revalidation.
- AES-GCM decrypted plaintext goes to `Results/outputs/`.
- Certificate reply limit of 4 KiB (an application limit, not a spec limit). Timeouts: 10 s connect, 30 s read. No Cancel button.
- Strict certificate parsing. Recovered key masked, with Reveal/Hide and a 30 s auto re-mask. No clipboard copy.
- `beta == 1` is accepted with a security warning.
- Existing `private_key.txt` / `public_key.txt` are never generated, modified or overwritten.

## 3. Deliverables produced
- `requirements_v2.md`: merged and renumbered. `requirements_v1.md` left untouched.
- `interrogation.md`, three written answers:
  - How RSA-PSS verification works, and why the CRLF bytes, username, `p` and `alpha` checks still matter after a valid signature.
  - Why reusing the exponent `b` across groups exposes plaintext ratios, with a worked toy example and a no-known-plaintext attack in about 2^24 trials.
  - Why the plaintext integer must be below `p`, and how Base64 input guarantees it (`x <= 0x7A7A7A7A`, never zero).
- `design_v1.md`, revised once after review. The two-file write was changed from "two `os.replace` calls" to a transactional writer:
  - stage temp files, copy-back-up existing targets, replace in order, restore on failure;
  - never delete an existing user file;
  - a failed rollback preserves the backups and reports them;
  - key file written first, so a crash leaves only an obviously incomplete orphan;
  - a certificate is verified in memory before it is saved, so a rejected one cannot overwrite a good saved copy;
  - residual risk: a hard crash between two replaces, which a write-ahead journal would remove but was judged disproportionate.

## 4. Implementation
- `elgamal_client.py` (single file, layered): validation, crypto, certificates, protocol, storage, self-tests, services, Tkinter GUI.
- `tests/` with a fake server on `127.0.0.1`: 141 tests, all passing.
- `README.md`, `requirements.txt` (`cryptography==50.0.2`), and `.gitignore` additions (`Results/`, `aes_key_*`, `*.hmackey`).
- Environment confirmed: Python 3.14.7, Tk 9.0, `cryptography` 50.0.2.

### Results worth remembering
- The spec's framing, AES-GCM and HMAC vectors all pass.
- The real test certificate verifies against your real CA key, and each modified copy is rejected.
- Failure injection at every storage step leaves existing files intact.
- The GUI smoke test found a real bug (a Tk variable read inside a worker thread). It was fixed.

## 5. Not done / open
- **Real server:** not tested. It needs the server address, port and username, entered in the GUI at run time and never stored.
- **Layout:** not visually checked. My screenshot attempt was denied by the permission system and I did not retry another way.
- **Your keypair:** `private_key.txt` was never opened, so it has not been tested against your real certificate. The app expects one decimal integer.
- **Hard-crash window:** a kill or power loss between two replaces can still leave a mixed state. It is documented, and leftover backups are listed at the next start but never deleted.

## 6. Suggested manual check
1. Get HMAC Key, Compute HMAC, then Verify HMAC. It should say VERIFIED.
2. Change a byte of the file and verify again. It should say FAILED, not an error.
3. Fetch `mperkin2`'s certificate. It should verify.
4. Fetch your own certificate, choose a ciphertext file and `private_key.txt`, then decrypt. The key should appear masked.
