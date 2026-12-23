# Contributing to `avf-doctor`

Contributions that improve accuracy, coverage, or ergonomics while honoring our core design constraints are warmly welcome.

## Design Constraints

1. **Zero runtime dependencies**: `avf_doctor/` must use the Python 3.10+ standard library only.
2. **Strictly read-only & defensive**: Never mutate guest filesystems, binaries, or Android devices.
3. **Bounded parsing**: Always guard ELF/ZIP/procfs reads against malformed headers, zip bombs, and zip-slip traversal.
4. **Deterministic receipts**: Keep JSON output canonical so SHA-384 Merkle receipts remain reproducible.
5. **Automated tests**: Every parser rule, VirtIO device ID, or CLI flag change must include pure-stdlib `unittest` coverage.

## Local Development & Verification

```bash
# Run the full test suite (zero dependencies)
python3 -m unittest discover -s tests -v

# Smoke-test CLI locally without installing
python3 -m avf_doctor scan --json
python3 -m avf_doctor virtio
```

## Pull Request Checklist

- [ ] Pure Python 3.10+ stdlib only (no new third-party dependencies)
- [ ] All tests pass via `python3 -m unittest discover -s tests -v`
- [ ] No hardcoded personal paths, secrets, or proprietary test artifacts
- [ ] Updated `README.md` if CLI flags or output schemas changed
