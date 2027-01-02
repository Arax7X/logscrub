import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class SecretArn(unittest.TestCase):
    def test_the_name_of_an_aws_secret_stays(self):
        line = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db-AbCdEf"
        self.assertEqual(clean(line), line)

    def test_a_secret_still_goes(self):
        self.assertEqual(clean("client_secret:Zk3-9aQ"), "client_secret:<secret_1>")


if __name__ == "__main__":
    unittest.main()
