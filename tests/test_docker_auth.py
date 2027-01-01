import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class DockerAuth(unittest.TestCase):
    def test_a_saved_login(self):
        self.assertEqual(clean('{"auths":{"r.io":{"auth":"dXNlcjpwYXNzd29yZA=="}}}'),
                         '{"auths":{"r.io":{"auth":"<secret_1>"}}}')

    def test_other_settings_stay(self):
        for line in ('{"auth":"oauthbearer"}', '{"auth": "disabled"}'):
            self.assertEqual(clean(line), line)


if __name__ == "__main__":
    unittest.main()
