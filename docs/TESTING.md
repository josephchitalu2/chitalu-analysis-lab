# Verification

Requires Python 3.10+; no third-party dependencies for these checks. Run from the repository root:

```bash
python3 scripts/check_docs.py

python3 -m unittest discover -s tests -v
python3 tools/triage.py training/hello.txt
```

The static triage tests include symbolic-link and FIFO rejection, bounded
reads, and detection of a file modified during collection. They do not establish
VM containment, dynamic malware behaviour or detection accuracy.

GitHub Actions runs the available checks on pushes and pull requests. Record actual browser, environment, service-integration and recovery tests when those features exist. Do not interpret passing link checks as production or security verification.
