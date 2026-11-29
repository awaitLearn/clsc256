# Installation and Dependencies

## Runtime requirements

- Python 3.9 or newer.
- The CLSC-256 core implementation uses only the Python standard library.
- No third-party package is required to import `clsc256` or run the unit tests.

## Install the package

From the project root:

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

## Install optional audit dependencies

The audit scripts `audit/audit_v8.py` and `audit/commit_attacks.py` use the `cryptography` package to compare the experimental construction with AES-GCM and ChaCha20-Poly1305.

Install it with either command:

```bash
python -m pip install -e ".[audit]"
```

or:

```bash
python -m pip install -r requirements-audit.txt
```

## Run tests and audit scripts

```bash
python -m unittest discover -s tests -v
python audit/audit_v8.py
python audit/commit_attacks.py
python audit/permutation_analysis.py
```

`permutation_analysis.py` and the core test suite use only the Python standard library.

## IDE note

Words such as `chain`, `nonce`, `ciphertext`, and `ratchet` are ordinary English identifiers and are not Python modules. A spelling extension may underline them if its dictionary does not recognize cryptographic terminology. That is not a Python runtime error. Select the project's Python 3.9+ interpreter in the IDE and inspect the exact diagnostic code before treating an underline as a missing dependency.
