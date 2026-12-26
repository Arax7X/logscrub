# Using Logscrub

Needs Python 3.10 or newer and nothing else.

```sh
pip install git+https://github.com/Arax7X/logscrub
logscrub app.log > clean.log
kubectl logs my-pod | logscrub
```

`--keep ip` leaves a kind in. `--check` prints nothing and exits 1 if anything would be
removed.

It works on patterns, one line at a time, so it cannot find everything (names and postal
addresses, for example). Look over the result before sharing it.

## Development

```sh
python -m unittest discover -s tests
```
