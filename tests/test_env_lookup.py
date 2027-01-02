import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class EnvLookupTests(unittest.TestCase):
    def test_reading_the_environment_is_not_a_secret(self):
        for line in ("const c = new Client({ api_key=process.env.API_KEY })",
                     'api_key = os.environ["API_KEY"]',
                     "password = os.getenv('DB_PASSWORD')",
                     "secret = ENV['SECRET_KEY']",
                     "token: import.meta.env.TOKEN,"):
            self.assertEqual(clean(line), line)

    def test_a_typed_password_is_still_removed(self):
        for line in ("password=hunter2.Secret",
                     'password=process.env.PW||"x"',
                     "password=process.env.PWsuffix!9"):
            self.assertNotEqual(clean(line), line)


if __name__ == "__main__":
    unittest.main()
