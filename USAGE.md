# Using Logscrub

Needs Python 3.10 or newer and nothing else.

```sh
pip install git+https://github.com/Arax7X/logscrub
logscrub app.log > clean.log
kubectl logs my-pod | logscrub
```

`--keep ip` leaves a kind in. `--check` lists the lines that have something (never the values)
and exits 1 if there are any.

It works on patterns, one line at a time, so it cannot find everything (names and postal
addresses, for example). Look over the result before sharing it.

## Stop it before it is committed

With [pre-commit](https://pre-commit.com), in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Arax7X/logscrub
    rev: v0.2.1
    hooks:
      - id: logscrub
```

It checks `.log` files; set `files:` for other names.

## In GitHub Actions

```yaml
name: Logs
on: pull_request
permissions:
  contents: read
jobs:
  logscrub:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Arax7X/logscrub@v0.2.1
        with:
          path: logs
```

This blocks a merge, but the data is already in the branch's history by then. Use the
pre-commit hook to keep it out in the first place.

## Development

```sh
python -m unittest discover -s tests
```

## Your own patterns

`--also REGEX` also removes whatever the pattern matches, for example `--also "CUST-\d+"`. It can be repeated. This is on the main branch and not yet in a release.

## Values that may stay

`--allow REGEX` leaves in a value when the whole of it matches, for example
`--allow ".*@example\.com" --allow "127\.0\.0\.1"`. It can be repeated.

## Network addresses and output

```sh
logscrub app.log --keep-private-ips -o clean.log
```

MAC addresses are removed too.

## What gets removed

`logscrub --list-kinds` prints the names you can pass to `--keep`.
