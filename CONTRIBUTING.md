# Contributing to `titanward-collector`

We welcome bug fixes, OS/distro EOL updates, manifest parser improvements, and secret-guard test cases.

## Hard Invariants (Every PR Must Preserve)

1. **Zero external runtime dependencies:** `collectors/titanward-assess-modern.py` must use Python 3.8+ standard library only; `collectors/titanward-assess-legacy.sh` must stay strict POSIX `/bin/sh`.
2. **Zero network capability:** Never import `socket`, `urllib`, `http`, `requests`, `ssl`, or invoke `curl`/`wget`/`nc` inside collectors.
3. **Zero secret files opened:** Any new file reader must pass through `safe_read_text()` and respect `is_forbidden_path()`.
4. **Fail-closed output:** Any new output field must pass through `scan_for_secrets()` and stay within the 60 KiB (`61,440` byte) API budget.
5. **Tests required:** Run `python3 tests/test_collector.py` and confirm 100% pass before opening a pull request.

## Local Verification

```sh
python3 tests/test_collector.py
sh -n collectors/titanward-assess-legacy.sh
```

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0 (`LICENSE`).
