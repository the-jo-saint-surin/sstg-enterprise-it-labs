# Offline verification

Run from the public repository root with Python 3.10 or newer:

```sh
python -B run_all_tests.py
python -B -m unittest discover -s ci -v
python -B ci/verify_offline_reports.py
python -B ci/verify_public_boundary.py
```

The report verifier checks deterministic synthetic fixture output and expected exit codes. The boundary verifier checks tracked filenames only; it is not a secret scanner. No live credentials, employer data, or private lab configuration belong in this repository.
