import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class Encoded(unittest.TestCase):
    def test_inside_another_address(self):
        self.assertEqual(clean("next=%2Flogin%3Fpassword%3Dhunter22%26user%3Dbob"),
                         "next=%2Flogin%3Fpassword%3D<secret_1>%26user%3Dbob")


if __name__ == "__main__":
    unittest.main()
