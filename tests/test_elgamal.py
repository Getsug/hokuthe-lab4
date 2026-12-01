import base64
import secrets
import unittest

import elgamal_client as ec

P, ALPHA = ec.EXPECTED_P, ec.EXPECTED_ALPHA
A = 123456789
BETA = pow(ALPHA, A, P)


def make_file(lines):
    return b"".join(l + b"\r\n" for l in lines)


def fresh_b64_key():
    return base64.b64encode(secrets.token_bytes(32))


class ElGamalTests(unittest.TestCase):
    def test_round_trip(self):
        for _ in range(25):
            b64 = fresh_b64_key()
            lines = ec.elgamal_encrypt_key(b64, P, ALPHA, BETA)
            self.assertEqual(len(lines), 11)
            self.assertTrue(all(len(l) == 12 for l in lines))
            pairs = ec.parse_ciphertext_file(make_file(lines), P)
            self.assertEqual(ec.elgamal_decrypt_pairs(pairs, P, A), b64)

    def test_known_ciphertext(self):
        """Hand-built ciphertext with fixed b, independent of the encrypt function."""
        b64 = b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        b = 987654321
        sigma, delta = pow(ALPHA, b, P), pow(BETA, b, P)
        lines = []
        for i in range(0, 44, 4):
            x = int.from_bytes(b64[i:i + 4], "big")
            lines.append(base64.b64encode(sigma.to_bytes(4, "big") + (delta * x % P).to_bytes(4, "big")))
        pairs = ec.parse_ciphertext_file(make_file(lines), P)
        self.assertEqual(ec.elgamal_decrypt_pairs(pairs, P, A), b64)

    def test_sigma_values_distinct_and_fresh_b(self):
        lines = ec.elgamal_encrypt_key(fresh_b64_key(), P, ALPHA, BETA)
        sigmas = {base64.b64decode(l)[:4] for l in lines}
        self.assertEqual(len(sigmas), 11)          # collision odds are ~1e-8

    def test_encrypt_same_key_twice_differs(self):
        b64 = fresh_b64_key()
        self.assertNotEqual(ec.elgamal_encrypt_key(b64, P, ALPHA, BETA),
                            ec.elgamal_encrypt_key(b64, P, ALPHA, BETA))

    def test_wrong_exponent_rejected_or_garbage(self):
        b64 = fresh_b64_key()
        pairs = ec.parse_ciphertext_file(make_file(ec.elgamal_encrypt_key(b64, P, ALPHA, BETA)), P)
        with self.assertRaises(ec.ValidationError):
            ec.elgamal_decrypt_pairs(pairs, P, A + 1)

    def test_encrypt_input_checks(self):
        with self.assertRaises(ValueError):
            ec.elgamal_encrypt_key(b"short", P, ALPHA, BETA)
        with self.assertRaises(ValueError):
            ec.elgamal_encrypt_key(fresh_b64_key(), P, ALPHA, 0)
        with self.assertRaises(ValueError):
            ec.elgamal_encrypt_key(fresh_b64_key(), P, ALPHA, P)
        with self.assertRaises(ValueError):          # group value not smaller than p
            ec.elgamal_encrypt_key(b"\xff" * 44, P, ALPHA, BETA)

    def test_max_group_value_below_p(self):
        self.assertLess(int.from_bytes(b"zzzz", "big"), P)

    # --- ciphertext file validation (D5) ----------------------------------
    def good_lines(self):
        return ec.elgamal_encrypt_key(fresh_b64_key(), P, ALPHA, BETA)

    def bad(self, raw):
        with self.assertRaises(ec.ValidationError):
            ec.parse_ciphertext_file(raw, P)

    def test_missing_final_crlf_tolerated(self):
        raw = make_file(self.good_lines())[:-2]
        self.assertEqual(len(ec.parse_ciphertext_file(raw, P)), 11)

    def test_validation_cases(self):
        lines = self.good_lines()
        good = make_file(lines)
        self.bad(make_file(lines[:10]))
        self.bad(make_file(lines + [lines[0]]))
        self.bad(good + b"\r\n")                                  # trailing blank line
        self.bad(good.replace(b"\r\n", b"\n"))                    # LF only
        self.bad(make_file(lines[:10] + [b"AAAA"]))               # wrong length
        self.bad(make_file(lines[:10] + [b"A" * 12]))             # not '=' padded
        self.bad(make_file(lines[:10] + [b"!" * 11 + b"="]))      # bad characters
        self.bad(b"x" * 5000)
        self.bad(b"")

    def test_range_checks(self):
        lines = self.good_lines()

        def with_pair(sigma, y2):
            blob = base64.b64encode(sigma.to_bytes(4, "big") + y2.to_bytes(4, "big"))
            return make_file(lines[:10] + [blob])
        self.assertEqual(len(ec.parse_ciphertext_file(with_pair(1, 0), P)), 11)
        self.bad(with_pair(0, 5))                 # sigma = 0
        self.bad(with_pair(P, 5))                 # sigma = p
        self.bad(with_pair(5, P))                 # y2 = p
        self.bad(with_pair(2 ** 32 - 1, 5))
        self.bad(with_pair(5, 2 ** 32 - 1))

    def test_non_canonical_base64_rejected(self):
        lines = self.good_lines()
        # last char before '=' carries only 2 data bits; flipping spare bits makes it non-canonical
        first = lines[0]
        alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        idx = alphabet.index(first[10:11])
        alt = alphabet[idx ^ 1:(idx ^ 1) + 1]
        forged = first[:10] + alt + b"="
        self.bad(make_file([forged] + lines[1:]))

    def test_decrypted_text_must_be_valid_key(self):
        # a well-formed ciphertext of 44 ASCII chars that is not valid base64 of 32 bytes
        text = b"A" * 44
        sigma_b = 777
        sigma, delta = pow(ALPHA, sigma_b, P), pow(BETA, sigma_b, P)
        lines = [base64.b64encode(sigma.to_bytes(4, "big") +
                                  (delta * int.from_bytes(text[i:i + 4], "big") % P).to_bytes(4, "big"))
                 for i in range(0, 44, 4)]
        pairs = ec.parse_ciphertext_file(make_file(lines), P)
        with self.assertRaises(ec.ValidationError):
            ec.elgamal_decrypt_pairs(pairs, P, A)


if __name__ == "__main__":
    unittest.main()
