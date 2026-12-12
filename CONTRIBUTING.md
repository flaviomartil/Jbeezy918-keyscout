# Contributing to KeyScout

Thanks for helping. Small pull requests are welcome.

1. Fork the repo and make a branch.
2. `python3 -m pip install -r requirements.txt`
3. Make your change and add a test in `tests/`.
4. Run `python3 -m pytest -q tests`. All tests must pass.
5. Open a pull request that says what you changed and why.

Rules:
- Never commit a real API key, even an expired one. Tests build fake keys at runtime.
- Nothing may send a user's keys or vault anywhere. Everything stays on their computer.
- Key checks must be read-only and free (no calls that create, charge or send anything).
