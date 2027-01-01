import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class PasswordHashes(unittest.TestCase):
    def test_bcrypt_and_argon2(self):
        bcrypt = "$2b$12$" + "KIXQJz1b2c3d4e5f6g7h8u" + "Wv9x0y1z2A3B4C5D6E7F8G9H0I1J2K."
        argon = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        self.assertEqual(clean(f"hash={bcrypt} other={argon}"), "hash=<secret_1> other=<secret_2>")


if __name__ == "__main__":
    unittest.main()
