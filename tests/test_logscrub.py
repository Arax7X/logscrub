import logscrub
import contextlib
import io
import tempfile
import time
import unittest
from pathlib import Path

from logscrub import Scrubber, main


def scrub(text):
    return Scrubber().line(text)


class Logscrub(unittest.TestCase):
    def test_same_value_gets_same_label(self):
        s = Scrubber()
        self.assertEqual(s.line("a@x.io b@x.io a@x.io"), "<email_1> <email_2> <email_1>")

    def test_removes_each_kind(self):
        for text, secret in [
            ("Authorization: Bearer abcdefgh12345", "abcdefgh12345"),
            ('{"password": "s3cretpw"}', "s3cretpw"),
            ("redis://:hunter2@cache/0", "hunter2"),
            ("card 4111 1111 1111 1111 declined", "4111 1111"),
            ("to NL91 ABNA 0417 1643 00 ok", "ABNA"),
            ("client 2001:db8::1 connected", "2001:db8"),
            ("from 10.0.0.1.", "10.0.0.1"),
        ]:
            self.assertNotIn(secret, scrub(text), text)

    def test_names_with_prefixes_quotes_and_known_formats(self):
        for text, secret in [
            ("DB_PASSWORD=abc123", "abc123"),
            ("client_secret=zzz999&x=1", "zzz999"),
            ("refreshToken: qqq111", "qqq111"),
            ('password="two words here"', "words"),
            ("Authorization: token abcdef1234567890", "abcdef1234567890"),
            ("Cookie: session=abcdef123456", "abcdef123456"),
            ("key AKIA" + "ABCDEFGHIJKLMNOP", "ABCDEFGHIJ"),
            ("push with ghp_" + "a1" * 18, "a1a1a1"),
            ("iban nl91abna0417164300", "abna"),
            ("q=jo%40example.com", "example.com"),
        ]:
            self.assertNotIn(secret, scrub(text), text)

    def test_private_key_blocks(self):
        begin, end = "-----BEGIN RSA PRIVATE " + "KEY-----", "-----END RSA PRIVATE " + "KEY-----"
        s = Scrubber()
        out = "".join(s.line(line) for line in
                      ["start\n", begin + "\n", "MIIEsecret\n", end + "\n", "done\n"])
        self.assertNotIn("MIIEsecret", out)
        self.assertTrue(out.startswith("start\n") and out.endswith("done\n"))
        self.assertEqual(out.count("\n"), 5)
        one = scrub(f'{{"k":"{begin}\\nMIIEsecret\\n{end}","ok":1}}')
        self.assertEqual(one, '{"k":"<private_key>","ok":1}')

    def test_leaves_ordinary_text_alone(self):
        for text in ["2026-03-02 10:00:01 done", "order 1234567890123",
                     "version 1.2.3.4.5", "tokens=512 used", "token_count: 90", "Session: started", "std::vector", "took 250 ms"]:
            self.assertEqual(scrub(text), text)

    def test_passwords_in_awkward_places(self):
        for text in (r'{\"password\":\"Hunter2secret\"}', "<password>Hunter2secret</password>",
                     "<ns:Password>Hunter2secret</ns:Password>", "--password Hunter2secret",
                     "--api-key 'Hunter2secret'", "curl -u admin:Hunter2secret https://x",
                     "Set-Cookie: sid=Hunter2secret; HttpOnly", "JSESSIONID=Hunter2secret",
                     "Pwd={Hunter2;secret};x=1", "redis-cli -a Hunter2secret ping"):
            once = scrub(text)
            self.assertNotIn("Hunter2", once, text)
            self.assertNotIn(";secret", once, text)
            self.assertEqual(scrub(once), once, text)

    def test_long_lines_stay_fast(self):
        start = time.monotonic()
        for text in ("--" * 20000 + "password", "<" + "a" * 40000, "redis-cli " * 4000):
            scrub(text)
        self.assertLess(time.monotonic() - start, 5)

    def test_options_that_are_not_passwords_stay(self):
        for text in ["docker run -u 1000:1000 app", "--token-file /run/t", "--password --verbose",
                     "git push -u origin main", "<tokens>512</tokens>"]:
            self.assertEqual(scrub(text), text)

    def test_running_twice_changes_nothing(self):
        once = scrub("token=abc123 mail a@x.io")
        self.assertEqual(scrub(once), once)

    def check(self, content):
        with tempfile.TemporaryDirectory() as folder, \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()):
            (Path(folder) / "a.log").write_bytes(content)
            return main(["--check", "--github", folder]), out.getvalue()

    def test_check_names_the_line_but_not_the_value(self):
        code, out = self.check(b"ok\r\nmail a@x.io\r\n")
        self.assertEqual(code, 1)
        self.assertIn("a.log,line=2,title=logscrub::email", out)
        self.assertNotIn("a@x.io", out)

    def test_utf16_is_checked_and_binary_is_not_a_pass(self):
        self.assertEqual(self.check("mail a@x.io\n".encode("utf-16"))[0], 1)
        self.assertEqual(self.check(b"\x1f\x8b\x08\x00data")[0], 2)
        self.assertEqual(self.check(b"ok\n" * 3000 + b"\x00")[0], 2)

class Also(unittest.TestCase):
    def test_own_pattern(self):
        cleaned = Scrubber(also=[r"CUST-\d+"]).line("order for CUST-1234 and CUST-1234\n")
        self.assertEqual(cleaned, "order for <custom_1> and <custom_1>\n")

class Mac(unittest.TestCase):
    def test_mac_address(self):
        line = logscrub.Scrubber().line("dhcp aa:bb:cc:00:11:22 and AA-BB-CC-00-11-22 at 12:30:45")
        self.assertEqual(line, "dhcp <mac_1> and <mac_2> at 12:30:45")

class PrivateAddresses(unittest.TestCase):
    def test_only_public_addresses_go(self):
        line = logscrub.Scrubber(keep_private=True).line("10.0.0.5 -> 8.8.8.8")
        self.assertEqual(line, "10.0.0.5 -> <ip_1>")

class Output(unittest.TestCase):
    def test_output_file_and_input_protection(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stderr(io.StringIO()):
            source, target = Path(folder) / "a.log", Path(folder) / "b.log"
            source.write_bytes(b"mail a@example.com\n")
            self.assertEqual(logscrub.main([str(source), "-o", str(target)]), 0)
            self.assertEqual(target.read_bytes(), b"mail <email_1>\n")
            with self.assertRaises(SystemExit):
                logscrub.main([str(source), "-o", str(source)])
            self.assertEqual(source.read_bytes(), b"mail a@example.com\n")

class ListKinds(unittest.TestCase):
    def test_kinds_are_listed(self):
        import contextlib, io, logscrub
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(logscrub.main(["--list-kinds"]), 0)
        self.assertIn("key", out.getvalue().split())

class BadOutput(unittest.TestCase):
    def test_folder_as_output(self):
        import contextlib, io, tempfile, logscrub
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(logscrub.main(["-o", folder, "-"]), 2)


class OutputInsideFolder(unittest.TestCase):
    def test_the_output_is_not_read_back_as_input(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "a.log").write_text("mail a@b.com\n" * 2000)
            out = Path(folder, "clean.log")
            out.write_text("old result\n")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([folder, "-o", str(out)]), 0)
            self.assertEqual(out.read_text(), "mail <email_1>\n" * 2000)


class UrlPasswords(unittest.TestCase):
    def test_an_at_sign_in_the_password_is_removed_whole(self):
        self.assertEqual(scrub("postgres://admin:p@ssw0rd@db:5432/x"),
                         "postgres://admin:<secret_1>@db:5432/x")

class IbanFollowedByAWord(unittest.TestCase):
    def test_capitals_after_an_iban_do_not_hide_it(self):
        for after in ("BIC ABNANL2A", "EUR", "OK"):
            self.assertEqual(scrub(f"to NL91 ABNA 0417 1643 00 {after}"), f"to <iban_1> {after}")

class NotSecrets(unittest.TestCase):
    def test_placeholders_and_status_words_stay(self):
        for text in ["token: expired, refreshing", "password: required.", "secret=None token=null",
                     "password=**** api_key=undefined", "password=%s secret=${SECRET}",
                     "token={{ token }} pwd=$DB_PASSWORD", "basic authentication enabled",
                     "Basic Authentication is on"]:
            self.assertEqual(scrub(text), text)

    def test_real_values_beside_them_still_go(self):
        self.assertNotIn("ecret99", scrub("password=$ecret99"))
        self.assertNotIn("nonesuch1", scrub("password=nonesuch1"))
        self.assertNotIn("dXNlcjpwYXNz", scrub("Basic dXNlcjpwYXNz"))

class MoreTokens(unittest.TestCase):
    def test_webhook_addresses_and_newer_token_formats(self):
        for secret, text in [
            ("T0AAAA/B0BBBB/" + "x" * 24, "POST https://hooks.slack.com/services/{}"),
            ("y" * 68, "https://discord.com/api/webhooks/123456/{}"),
            ("glpat-" + "a1" * 10, "clone with {}"),
            ("whsec_" + "a1" * 16, "signing {}"),
            ("hf_" + "a1" * 17, "model hub {}"),
        ]:
            out = scrub(text.format(secret))
            self.assertIn("<token_1>", out, text)
            self.assertNotIn(secret, out)


class CloudKeys(unittest.TestCase):
    def test_storage_keys_and_link_signatures(self):
        fake = "Fake" * 10
        for before in (f"AccountName=demo;AccountKey={fake}==;x=1",
                       f"GET https://demo.example/f?sv=2024&sig={fake}%3D&se=2026",
                       f"GET /k?X-Amz-Date=1&X-Amz-Signature={'0a' * 32}"):
            after = logscrub.Scrubber().line(before)
            self.assertNotIn("Fake", after)
            self.assertNotIn("0a0a", after)
            self.assertIn("<secret_1>", after)
        self.assertEqual(logscrub.Scrubber().line("?sig=short&design=abcdefghijklmnopqrs"),
                         "?sig=short&design=abcdefghijklmnopqrs")


class ConnectionString(unittest.TestCase):
    def test_password_with_spaces(self):
        for before, after in [
                ("Server=db;User Id=sa;Pwd=fake pass words;Timeout=5",
                 "Server=db;User Id=sa;Pwd=<secret_1>;Timeout=5"),
                ("Data Source=db;Password=fake pass words\n",
                 "Data Source=db;Password=<secret_1>\n"),
                ("Server=db;Password=fakepass; retrying now",
                 "Server=db;Password=<secret_1>; retrying now")]:
            self.assertEqual(logscrub.Scrubber().line(before), after)


class MorePasswords(unittest.TestCase):
    def test_mysql_and_pass_names(self):
        for before in ("mysql -u root -pFakePass123 shop", "mysqldump -h db -pFakePass123 shop",
                       "DB_PASS=FakePass123", "smtp_pass: 'FakePass123'", "passphrase=FakePass123"):
            self.assertNotIn("FakePass", logscrub.Scrubber().line(before), before)
        for before in ("mysql -h db -P 3306 --protocol=tcp", "mysqld -port3306",
                       "first_pass: done", "compass=north"):
            self.assertEqual(logscrub.Scrubber().line(before), before)


class EscapedQuote(unittest.TestCase):
    def test_the_rest_of_the_password_does_not_stay(self):
        self.assertEqual(logscrub.Scrubber().line(r'{"password": "Fake\"Pass99", "x": 1}'),
                         '{"password": "<secret_1>", "x": 1}')
        # A value that simply ends in a backslash is still found.
        self.assertEqual(logscrub.Scrubber().line("password='C:\\dir\\' next"),
                         "password='<secret_1>' next")


class HashSyntax(unittest.TestCase):
    def test_ruby_and_php_hashes(self):
        for before, after in [
                ('{"password"=>"Fake pass99", "id"=>"7"}', '{"password"=>"<secret_1>", "id"=>"7"}'),
                ("['api_key' => 'FakeKey99']", "['api_key' => '<secret_1>']"),
                ("{:password=>\"FakePass99\"}", "{:password=>\"<secret_1>\"}"),
                ("password => FakePass99", "password => <secret_1>"),
                ('"smtp_pass"=>"FakePass99"', '"smtp_pass"=>"<secret_1>"')]:
            self.assertEqual(logscrub.Scrubber().line(before), after)


class AlreadyMasked(unittest.TestCase):
    def test_masked_values_are_not_reported(self):
        for text in ('{"password"=>"[FILTERED]"}', "token: [REDACTED]", '"password": "(hidden)"',
                     "api_key=XXXXXXXXXXXX", "secret=redacted.", "Password=<removed>"):
            s = logscrub.Scrubber()
            self.assertEqual(s.line(text), text)
            self.assertFalse(s.counts)
        # A real value that only starts like one is still removed.
        self.assertNotIn("hidden99", logscrub.Scrubber().line("password=hidden99"))


class PasswordAfterP(unittest.TestCase):
    def test_sshpass_and_registry_logins(self):
        for before in ("sshpass -p 'FakePass99' ssh host", "sshpass -pFakePass99 scp a b:",
                       "+ docker login -u bot -p FakePass99 registry.invalid",
                       "podman login -p FakePass99 quay.invalid",
                       "helm registry login r.invalid -u bot -p FakePass99"):
            self.assertNotIn("FakePass99", logscrub.Scrubber().line(before), before)
        for before in ("docker run -p 8080:80 nginx", "docker login --password-stdin -u bot",
                       "sshpass -e ssh -p 2222 host"):
            self.assertEqual(logscrub.Scrubber().line(before), before)


class MailAndChatKeys(unittest.TestCase):
    def test_sendgrid_pypi_and_telegram(self):
        for secret, text in [
                ("SG." + "a" * 22 + "." + "b" * 43, "key {} rejected"),
                ("pypi-AgE" + "c" * 60, "uploading with {}"),
                ("123456789:" + "d" * 35, "POST https://api.telegram.org/bot{}/sendMessage")]:
            self.assertEqual(logscrub.Scrubber().line(text.format(secret)), text.format("<token_1>"))


class GoAssignment(unittest.TestCase):
    def test_colon_equals(self):
        for before, after in [('password := "FakePass99"', 'password := "<secret_1>"'),
                              ("apiKey:=FakePass99", "apiKey:=<secret_1>"),
                              ("smtp_pass := FakePass99", "smtp_pass := <secret_1>")]:
            self.assertEqual(logscrub.Scrubber().line(before), after)


class SemicolonInPassword(unittest.TestCase):
    def test_the_part_after_a_semicolon_goes_too(self):
        for before, after in [("password=ab;cd99", "password=<secret_1>"),
                              ("password=abcd;ef;gh failed", "password=<secret_1> failed"),
                              ("password=abc123;user=bob", "password=<secret_1>;user=bob"),
                              ("password=abc123; retrying", "password=<secret_1>; retrying"),
                              ("password=abc123;User Id=bob", "password=<secret_1>;User Id=bob"),
                              ("token=abc123;HttpOnly;Path=/", "token=<secret_1>;HttpOnly;Path=/")]:
            self.assertEqual(logscrub.Scrubber().line(before), after)


class SqlStatements(unittest.TestCase):
    def test_passwords_in_create_and_alter_user(self):
        for before, after in [
                ("CREATE USER bob WITH PASSWORD 'FakePass99';", "CREATE USER bob WITH PASSWORD '<secret_1>';"),
                ("ALTER ROLE bob ENCRYPTED PASSWORD 'Fake''s pass'", "ALTER ROLE bob ENCRYPTED PASSWORD '<secret_1>'"),
                ("create user 'bob'@'%' identified by 'FakePass99'", "create user 'bob'@'%' identified by '<secret_1>'"),
                ("ALTER USER bob IDENTIFIED WITH mysql_native_password BY 'FakePass99'",
                 "ALTER USER bob IDENTIFIED WITH mysql_native_password BY '<secret_1>'")]:
            self.assertEqual(logscrub.Scrubber().line(before), after)
        for text in ("request identified by 'abc-123' took 3ms", "reset password 'link' sent",
                     "CREATE USER bob IDENTIFIED BY '<hidden>'"):
            self.assertEqual(logscrub.Scrubber().line(text), text)


class Allow(unittest.TestCase):
    def test_allowed_values_stay(self):
        s = logscrub.Scrubber(allow=[r".*@example\.com", r"127\.0\.0\.1"])
        self.assertEqual(s.line("help@example.com bob@corp.io 127.0.0.1 10.0.0.1"),
                         "help@example.com <email_1> 127.0.0.1 <ip_1>")
        self.assertEqual(s.counts, {"email": 1, "ip": 1})
        # Part of a value is not enough.
        self.assertEqual(logscrub.Scrubber(allow=["bob"]).line("bob@corp.io"), "<email_1>")

    def test_allow_on_the_command_line(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "a.log"
            log.write_text("from help@example.com\n")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--check", "--allow", r".*@example\.com", str(log)]), 0)


if __name__ == "__main__":
    unittest.main()
