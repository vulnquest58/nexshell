import json
import time
import unittest

from c2.auth import JWTAuth, PasswordHasher, _b64url_encode


class JWTAuthTests(unittest.TestCase):
    def setUp(self):
        self.auth = JWTAuth("unit-test-secret", expire_hours=1)

    def test_roundtrip(self):
        token = self.auth.create_token("operator", role="admin")
        payload = self.auth.verify_token(token)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["sub"], "operator")
        self.assertEqual(payload["role"], "admin")

    def test_tampered_payload_rejected(self):
        token = self.auth.create_token("operator", role="viewer")
        header, _, signature = token.split(".")
        forged = _b64url_encode(json.dumps({
            "sub": "operator",
            "role": "admin",
            "exp": int(time.time()) + 3600,
        }).encode())
        self.assertIsNone(self.auth.verify_token(
            f"{header}.{forged}.{signature}"
        ))

    def test_algorithm_none_rejected(self):
        header = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        payload = _b64url_encode(json.dumps({
            "sub": "admin",
            "role": "admin",
            "exp": int(time.time()) + 60,
        }).encode())
        self.assertIsNone(self.auth.verify_token(f"{header}.{payload}."))

    def test_expired_token_rejected(self):
        expired = JWTAuth("unit-test-secret", expire_hours=-1)
        token = expired.create_token("operator")
        self.assertIsNone(expired.verify_token(token))


class PasswordHasherTests(unittest.TestCase):
    def test_hash_and_verify(self):
        stored = PasswordHasher.hash("correct horse battery staple")
        self.assertTrue(PasswordHasher.verify(
            "correct horse battery staple", stored
        ))
        self.assertFalse(PasswordHasher.verify("wrong", stored))

    def test_hash_is_salted(self):
        first = PasswordHasher.hash("same-password")
        second = PasswordHasher.hash("same-password")
        self.assertNotEqual(first, second)
        self.assertTrue(PasswordHasher.verify("same-password", first))
        self.assertTrue(PasswordHasher.verify("same-password", second))

    def test_malformed_hash_rejected(self):
        self.assertFalse(PasswordHasher.verify("password", "not-a-hash"))


if __name__ == "__main__":
    unittest.main()
