Check one saved OPENPGPKEY line for a single base64 key and its padding.

[![Checks](https://github.com/bde-labs/openpgpkey-rr-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/openpgpkey-rr-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## 30-second quickstart

Run directly with uvx:

```sh
uvx --from git+https://github.com/bde-labs/openpgpkey-rr-check openpgpkey-rr-check samples/clean.txt
```

Or install with `pipx install git+https://github.com/bde-labs/openpgpkey-rr-check`. From a checkout, run `python3 -B -m openpgpkey_rr_check samples/clean.txt`.

Try the bundled synthetic samples:

```sh
python3 -B -m openpgpkey_rr_check samples/clean.txt; echo $?
python3 -B -m openpgpkey_rr_check samples/failing.txt; echo $?
```

Output:

```text
0
error bad-key
1
```

The clean sample prints nothing and exits 0. The failing sample prints `error bad-key` and exits 1. Use `-` as the path to read stdin.

## What it checks

It checks one saved line, optionally prefixed by the type word, for a single base64 token with valid alphabet, padding placement, and decoded size. It reports the first problem. It does not decode the token or check spare bits.

## Scope and non-goals

This is an offline line checker. It does not look up DNS, handle full resource records, comments, continuation syntax, generic record syntax, or ASCII armor. It does not parse OpenPGP packets or compare keys.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
