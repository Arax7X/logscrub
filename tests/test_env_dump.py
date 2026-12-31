import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class WorkingDirectoryTests(unittest.TestCase):
    def test_the_working_directory_is_not_a_password(self):
        for line in ("sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root",
                     "OLDPWD=/var/log", "PWD=/srv/app"):
            self.assertEqual(clean(line), line)

    def test_real_passwords_are_still_removed(self):
        for line in ("Server=db;Pwd=/Xy9kkq;", "DB_PWD=/Xy9kkq", "PWD=Xy9kkq2", "pwd=/Xy9kkq"):
            self.assertNotIn("Xy9kkq", clean(line), line)
