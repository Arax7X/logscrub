import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class NameValue(unittest.TestCase):
    def test_a_setting_given_as_name_and_value(self):
        self.assertEqual(clean('{"name": "DB_PASSWORD", "value": "s3cret value"}'),
                         '{"name": "DB_PASSWORD", "value": "<secret_1>"}')

    def test_other_names_stay(self):
        for line in ('{"name":"LOG_LEVEL","value":"debug"}',
                     '{"name":"PASSWORD_FILE","value":"/run/secrets/db"}'):
            self.assertEqual(clean(line), line)


if __name__ == "__main__":
    unittest.main()
