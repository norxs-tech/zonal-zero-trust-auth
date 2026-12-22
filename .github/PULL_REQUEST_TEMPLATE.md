## Summary

<!-- What does this change do, and why? -->

Closes #

## Checklist

- [ ] No heap allocation, exceptions, locks or dynamic containers in `src/` and `include/`
- [ ] Secrets are compared in constant time and overwritten on every path that ends a session
- [ ] Every state transition has a guard, every loop is bounded by a constant
- [ ] A frame that is not authenticated cannot end a session, take a slot or lock a node out
- [ ] New or changed behaviour has a test that fails without the change
- [ ] All tests pass with AddressSanitizer and UndefinedBehaviorSanitizer, `scripts/autosar_scan.sh` reports no finding
- [ ] `CHANGELOG.md` is updated, and `docs/TARA.md` and `docs/TRACEABILITY.md` if a threat or a requirement changes
- [ ] `NOTICE` and the bill of materials are updated (`python3 tools/generate_sbom.py`)

Please report vulnerabilities in private, see `SECURITY.md`.
