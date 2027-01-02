# Changelog

## Unreleased

- Removes Airtable, Terraform Cloud, Sentry, Supabase, Grafana Cloud, Mailgun and Fly.io tokens.
- `--check --json` output.
- Code that reads a secret from the environment, such as `process.env.API_KEY`, is left in.
- The name in an AWS Secrets Manager ARN is no longer removed as a secret.
- `0.0.0.0`, which stands for every address, is left in.
- Browser versions such as `Chrome/120.0.0.0` are no longer removed as IP addresses.
- A setting after the word Bearer, such as `expires_in=3600`, is no longer removed as a token.
- bcrypt and Argon2 password hashes are removed.
- Passwords and tokens given as a `"name"` and `"value"` pair, as in container definitions, are removed.
- Values in coloured terminal output are found; before, a colour code hid most of them.
- Logs with many thousands of different values are no longer slow to clean.
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- Numbers such as (020) 555-1234 are hidden.
- Passwords and tokens in an encoded address (`password%3D...`) are removed.
- The saved login in a Docker configuration (`"auth": "..."`) is removed.
- Passwords written as `pass=` or `pw=` are removed.
- A count such as `max_token=4096` is no longer removed as a secret.
- Finds Mailchimp keys.
- Finds Slack app tokens.
- Finds Telegram bot tokens.
- Finds Microsoft Teams webhook URLs.
- Subscription key headers and login cookies are removed.
- Groq and Replicate API keys are found.
- Atlassian, Notion, Figma, New Relic and Square keys are found.
- Docker, RubyGems, GitLab runner, Netlify, Supabase and PlanetScale tokens are found.
- Google OAuth, Databricks, Pulumi and Doppler credentials are found.
- Postman API keys are masked.
- Linear API keys are masked.
- age secret keys are masked.
- HashiCorp Vault tokens are masked.
- Grafana service account tokens are masked.
- Stripe `sk_test_` and `rk_test_` keys are masked too.
- `'Authorization': 'Token ...'`, as printed from a header dictionary, is masked.
- Addresses such as `john.o'brien@example.com` are masked whole; before, `john.o'` stayed in the log.
- Settings such as `has_password=true` are no longer reported or masked.
- `PWD=/home/...` in sudo lines and environment dumps is no longer treated as a password.
- Numbers such as `+3.14159265` are no longer taken for phone numbers.
- Rotated `.gz` logs are read directly.
- Shopify and DigitalOcean access tokens are masked.
- Phone numbers that start with a country code, such as `+44 7700 900123`, are masked as `<phone_1>`.
- `--allow REGEX` leaves a value in, such as your public support address, so `--check` can pass.
- Passwords in SQL statements such as `CREATE USER ... PASSWORD` or `IDENTIFIED BY` are removed.
- A password holding `;` and written without quotes is removed whole.
- Passwords written with `:=`, as in Go code and Pascal, are removed.
- SendGrid and PyPI keys and Telegram bot addresses are removed.
- Passwords given with `-p` to `sshpass` and to `docker login`, `podman login` or `helm registry login` are removed.
- Values already masked, such as `[FILTERED]`, `[REDACTED]` or `XXXX`, are no longer reported as secrets.
- Passwords and keys written as `"password"=>"..."`, as Ruby on Rails and PHP log them, are removed.
- A quoted password holding an escaped quote is removed whole.
- Passwords in `mysql -p...` commands and in `passphrase=`, `DB_PASS=` or `SMTP_PASS=` are removed.
- A password with spaces in a database connection string is removed whole, not only the first word.
- Azure storage keys and the signature in shared or presigned links are removed.
- Slack and Discord webhook addresses and GitLab, Hugging Face and webhook signing keys are removed.
- Status words and placeholders (`token: expired`, `secret=None`, `${SECRET}`, `basic authentication`) are no longer reported as secrets.
- An IBAN followed by a word in capitals, such as `BIC` or `EUR`, is no longer missed.
- A password with `@` in a connection URL is removed whole, not only up to the first `@`.
- Writing the output inside a folder you are cleaning no longer makes it read its own result, which never ended.
- An output file that cannot be written is reported instead of crashing.
- `--list-kinds` shows what is removed.
- `--also REGEX` removes your own kinds of value, such as customer numbers.

## 0.2.1

- Removes passwords in escaped JSON, XML tags, command line options, braces and more session cookies

## 0.2.0

- New GitHub Action and pre-commit hook that stop logs with personal data
- `--check` lists the lines, and folders can be given
- UTF-16 logs are cleaned instead of passed through unchanged
- Private key blocks are removed
- Compressed and binary files are reported instead of looking clean

## 0.1.0

- First version
