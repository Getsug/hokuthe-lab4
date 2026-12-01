## Overview

This project involves developing a cryptographic client application that supports secure AES key distribution through digital certificate verification and El Gamal encryption. The client program retrieves a user's digital certificate from a cloud-based cryptographic server and verifies its authenticity using the Certificate Authority's (CA) pre-installed RSA public key. Certificate verification uses RSA-PSS with SHA-256 to establish trust in the recipient's public key before encryption. Once the certificate is verified, the client generates a random 256-bit AES key, encodes it in Base64, and encrypts the encoded key using the recipient's certified El Gamal public key. Encryption processes the Base64 string in 4-byte chunks, producing `(sigma, y2)` pairs that are subsequently encoded and saved in a structured text file. This ensures that only the intended recipient, who possesses the corresponding private key, can recover the original AES key.

The program also supports **AES-256-GCM** workflow, which encrypts files locally and supports server-assisted decryption; it also supports **HMAC**, which generates file authentication codes and submits them for server verification.

## Project Requirements

### 1. General

1. The application will be developed in **Python**, using **Python 3.14.7**, with compatibility verified for Tkinter and the `cryptography` package.
2. Use Tkinter for the Graphical User Interface (GUI). The GUI must not block on network calls; run fetch/verify/encrypt/HMAC/decrypt in a worker thread and marshal results back to the UI.
3. The project must include a **README.md** that explains installation, application startup, usage, testing, and project structure.
4. The deliverable Python file should be named `elgamal_client.py`.
5. The GUI shall use a clean, modern, and consistent visual design.
6. **`crypto_message_spec_v3.md` is the authoritative guide.** `crypto_message_spec_v2.md` may be referenced only where v3 defers to it or where the two are byte-identical (framing, transport, the AES-GCM test vector, the HMAC test vectors). Where they differ, v3 wins.
7. The client must import `hashlib` for the SHA-256 hashing in the HMAC and must **not** use Python's `hmac` module or any other standard HMAC implementation.
8. All client–server messages must use `crypto_message_spec_v3.md` framing: a **4-byte big-endian unsigned** `header_len`, followed by a UTF-8 JSON header of at most **1000 bytes** containing `type`, `username`, `payload_len`, followed by exactly `payload_len` raw payload bytes.
9. Receive loops must read exactly the stated number of bytes (a single `recv()` is not sufficient). Use one connection per request. The server's idle timeout is **60 seconds**.
10. Use **standard base64 with `=` padding** (never URL-safe base64) for all key, HMAC, and certificate-signature fields.
11. The program shall validate `username` against `crypto_message_spec_v3.md` 4.1 rules (`1–32` chars, `A–Z a–z 0–9 _ . -`) and `cert_username` against its stricter rule (`1–32` chars, `A–Z a–z 0–9 _ -`, **no dots**) **before opening a connection**. If rejected, surface a client-side error without contacting the server.
12. The program should check the size of any file it intends to send against the payload limit in `crypto_message_spec_v3.md` (1 MiB) before opening a connection and shall refuse to send if the limit would be exceeded, showing a client-side error that names the file and its size.
13. The program must read the CA's public RSA key from **`Pre_installed_CA_information.txt`** in the same local directory as the deliverable.
14. The client shall provide a separate input field for the recipient's Andrew ID. When requesting a certificate using **`get_certificate`**, the client must send its assigned username as **`username`** and the recipient's Andrew ID as **`cert_username`**. The returned certificate must be saved exactly as received.
15. If the server replies with `error` and `detail` exactly `"no certificate for that user"`, the client must show that message as "no certificate for that user" (not a program crash). Any other reply, connection failure, or malformed response must be reported clearly.
16. The client must verify each downloaded certificate before trusting its public key by performing the following checks in order:
    1. Validate the certificate's six-line format, including CRLF line endings.
    2. Verify the RSA-PSS signature using SHA-256, MGF1-SHA-256, and a 32-byte salt with the pre-installed CA public key.
    3. Confirm that the certificate username matches the requested recipient's username.
    4. Confirm that `p = 4294967291` and `alpha = 1000005` match the pre-installed CA information.
    5. Confirm that the user's public key is an integer between `1` and `p−1`, inclusive.
    If **any** check fails, the client must reject the certificate and must **not** use its public key.
17. The client must treat the certificate's first five lines as the signed content. The divider line is also part of the signed content.
18. The program must take note that all lines of the certificate end with a carriage-return/line-feed sequence (CRLF, `\r\n`). This includes the divider line and the final signature line. The certificate file must use Windows line endings throughout.
19. The client must generate a **random 256-bit AES key** using a **cryptographically secure source** (e.g., `secrets.token_bytes(32)`) and write its **base64 representation** (44 characters) to a file.
20. The client must extract the target user's **El Gamal public key** `(p, α, β)` from the verified certificate.
21. The client must **El Gamal-encrypt the base64 AES key** in **11 groups of 4 characters** each. For each group:
    - Interpret the 4 characters as a **32-bit unsigned integer** `x`.
    - Choose a **fresh random exponent** `b ∈ {1, …, p−1}` using a cryptographically secure source (`secrets.randbelow(p−1) + 1` or `random.SystemRandom().randint(1, p−1)`). Never use seeded `random`.
    - Compute `sigma = α^b mod p`, `δ = β^b mod p`, `y2 = δ · x mod p`.
    - Represent `sigma` and `y2` each as **4-byte big-endian unsigned integers** (8 bytes per group, sigma first), then **base64-encode** to 12 characters.

22. The El Gamal output file must contain **exactly one line per group, in order** (11 lines), each a 12-character base64 encoding of `sigma‖y2`, each terminated with **CRLF**, with no other content.
23. The program must **not** proceed with El Gamal encryption if certificate verification fails. Report the failure and abort.
24. The client shall provide a **Decrypt** action, separate from the encryption workflow, that allows the holder of the private exponent `a` to recover the AES key from an 11-line El Gamal ciphertext file.
    **Inputs:** the 11-line ciphertext file (e.g., `Results/received/elgamal_from_sender.txt`); the prime `p` (default `4294967291`, from `Pre_installed_CA_information.txt`); the recipient's private exponent `a`, loaded from a user-selected local file (e.g., `private_a.txt`). The exponent `a` must not be hard-coded, logged, printed, or committed.
    **Procedure (for each line, in order):**
    1. Base64-decode the 12-character line to 8 bytes.
    2. Split into `σ` (first 4 bytes, big-endian unsigned) and `y₂` (last 4 bytes, big-endian unsigned).
    3. Validate `1 ≤ σ < p` and `0 ≤ y₂ < p`; reject the file if any line fails.
    4. Compute `δ = σ^a mod p` and `δ⁻¹ = pow(δ, -1, p)`.
    5. Compute `x = (δ⁻¹ · y₂) mod p`.
    6. Convert `x` to 4 ASCII characters (big-endian).
    7. Append to the running string.
    **Outputs:** after 11 lines, the concatenated string must be exactly **44 characters**, a valid base64 string ending in `=`. The client base64-decodes it to obtain the **32-byte AES key**. The recovered 44-character base64 AES key is displayed in the UI **masked by default**, with an explicit **Reveal** action. Optionally, the recovered base64 key is written to `Results/received/aes_key_recovered_b64.txt`, redacted before commit.
    **Validation:** before decrypting, the client must verify the file has exactly 11 lines, each 12 base64 characters decoding to 8 bytes, with `σ, y₂ < p`. Any deviation must be rejected with a clear message.
    **Scope:** this action is part of the El Gamal workflow only. It must not be wired into the AES-GCM or HMAC workflows and must not reuse their keys.
25. The client shall support fetching its **own** certificate by entering its own Andrew ID, saving the raw bytes to `Results/outputs/cert_<yourid>.txt`, and verifying it against the CA RSA key per item 16. Successful verification of the client's own certificate is the prerequisite that ties the recipient-side decryption (item 24) to a keypair the client actually holds. If the client's own certificate fails verification, the Decrypt action shall be disabled and the UI shall explain why.
26. The AES workflow obtains a **32-byte key** via the `get_key` command (v3 §4.1) and decodes the base64 reply to raw bytes. The key is stored in a **workflow-specific field** so it cannot be reused by the HMAC workflow.
27. The program shall generate a **fresh 12-byte nonce** using `os.urandom(12)` for each file. A new nonce is generated on every encryption call.
28. The program instantiates `cryptography.hazmat.primitives.ciphers.aead.AESGCM(key)` and calls `encrypt(nonce, plaintext_bytes, None)` with **`None` as associated data**. The result is `ciphertext || tag` (`tag` is 16 bytes). The client reads the file's bytes in full before calling `encrypt`.
29. The encrypted file written to disk must be exactly **`nonce (12) || ciphertext (N) || tag (16)`**, totaling **N + 28 bytes**.
30. The program shall write a sibling file with the same base name and a `.key` extension (e.g., `report.txt.enc` and `report.txt.key`). The `.key` file contains the key as base64 text.
31. The client shall allow users to select an existing `.enc` file and its corresponding `.key` file, submit them to the server using the `decrypt` command, and save the returned results to results.
32. The program shall expose the **AES-GCM test vector** from v3 §9 as a `check_aes_vector()` function and shall run it at startup. If it does not match, the program shall refuse to send `decrypt` requests and shall show an error explaining that the AES-GCM implementation is incorrect.
33. The HMAC workflow obtains a **32-byte key** via `get_key` and decodes it to raw bytes. The key is stored in a **workflow-specific field** so it cannot be reused by the AES-GCM workflow.
34. The program shall derive two **32-byte** keys:
    - `Ki = bytes(k ^ 0x36 for k in key)`
    - `Ko = bytes(k ^ 0x5c for k in key)`
    **No padding to the SHA-256 block size (64 bytes) is applied.**
35. The program shall compute `HMAC = SHA-256( Ko || SHA-256( Ki || file_bytes ) )` using `hashlib.sha256()`:
    - `inner_digest = hashlib.sha256(Ki + file_bytes).digest()`
    - `hmac_digest = hashlib.sha256(Ko + inner_digest).digest()`
    - Use `.digest()` (32 raw bytes), **not** `.hexdigest()`.
36. The custom HMAC shall live in a single function named `custom_hmac`.
37. The program writes `<name>.hmac` (base64 text of the 32-byte HMAC) and `<name>.hmackey` (base64 text of the key) next to the original file.
38. The client should support **loading an existing `.hmac` and `.hmackey` pair** from disk and sending them to the server via `verify_hmac` (v3 §4.1) to check them.
39. The program shall map the `verify_hmac` reply to exactly one of three internal states:
    - `VERIFIED` — the MAC matched.
    - `FAILED` — the server replied with a well-formed `verify_result` whose `result` is `"FAILED"`. **This is a legitimate outcome, not a program error.**
    - `ERROR` — the server replied with `type == "error"`, or the connection failed, or any client-side validation failed.
    The three states must be rendered differently in the UI, and `FAILED` must never be shown as an error dialog or an exception.
40. On program start, the client runs `check_hmac_vectors()` against the HMAC test vectors in `crypto_message_spec_v3.md` 9 and refuses to send `verify_hmac` requests if they do not match.
41. Both the HMAC and AES-GCM implementations must match the test vectors in `crypto_message_spec_v3.md` 9 exactly.
42. The program must have a clear entry point (e.g., `main()` and `if __name__ == "__main__":`).
43. All network operations must not block the GUI's event loop (worker thread + result marshaling).
44. The client shall display clear success, failure, and error messages appropriate to each workflow. HMAC verification must distinguish `VERIFIED`, `FAILED`, and `ERROR`, while certificate verification must distinguish valid certificates from rejected certificates and processing errors. Failed verification must not be treated as a connection or application error.
45. The client must handle file I/O using binary mode where exact byte sequences (CRLF) matter, and must not alter line endings when reading or writing certificate and output files.
46. The client must never print, log, or display the AES key, HMAC key, El Gamal shared secret, or `b`, except when writing the `.key` / `.hmackey` files required by the spec. The recovered base64 AES key in the Decrypt action (item 24) is displayed only on explicit user Reveal 
47. A certificate's public key must never be used before verification succeeds.
48. The implementation must be **self-contained** in the directory folder and must not rely on hard-coded user-specific secrets other than the pre-installed CA public key file.
49. All output and input files must be clearly named and documented in the README. e.g:
    - `cert_<andrewid>.txt` :fetched certificate, raw bytes
    - `aes_key_b64.txt`: 44-char base64 AES key (El Gamal workflow)
    - `elgamal_encoded.txt` :11-line El Gamal output, CRLF
    - `<name>.enc` and `<name>.key`: AES-GCM ciphertext and key
    - `<name>.hmac` and `<name>.hmackey`: HMAC and key
    - `Pre_installed_CA_information.txt`: CA public key (input)
    - `crypto_message_spec_v3.md`: protocol spec (input)
50. All file-selection controls use standard OS file dialogs. The program shall confirm before overwriting any existing file it is about to write.
51. The GUI shall provide input fields for the server IP address, port (default `8080`), and the client's assigned username. The Certificate + El Gamal workflow shall provide a separate recipient username field for certificate retrieval. The client and recipient usernames must be validated according to their respective character restrictions in `crypto_message_spec_v3.md`.
52. The UI provides an **operation selector** (Certificate + El Gamal / AES-GCM / HMAC) and a **Start** control whose label changes with the selected workflow (e.g., **Fetch & Encrypt**, **Start Encrypting**, **Start Verifying**).
53. The UI provides separate **Get AES Key** and **Get HMAC Key** actions. Each workflow maintains its own in-memory key state to prevent accidental cross-workflow key reuse.
54. The UI provides **Browse** controls for selecting input files and output locations for each workflow. Selected file paths shall be displayed, and users shall be able to change their selections before starting.
55. The AES-GCM workflow shall provide file-selection controls for the plaintext input, encrypted output, existing `.enc` file, corresponding `.key` file, and decrypted output location. Separate Encrypt and Decrypt actions shall be enabled only when their respective required inputs are available.
56. The HMAC workflow exposes Browse controls for the input file, plus (for deferred verification) the `.hmac` / `.hmackey` pair, plus a **Start verifying** button enabled when the required inputs are present.
57. While an operation is running, the GUI shall disable conflicting actions and file-selection controls and display a progress bar in a fixed area at the bottom of the window. Upon completion or failure, controls shall return to their appropriate enabled or disabled states based on the available inputs, and the status area shall display the outcome.
58. The client program shall have a **`Results/outputs/` and `Results/received/`** folders. Every output file the program produces must be written to `Results/outputs/`, and every externally received artifacts must be placed in `Results/received/`. 