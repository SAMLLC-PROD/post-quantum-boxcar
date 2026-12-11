**What this changes and why**

**How it was tested**
<!-- e.g. the full suite in the reference image; new tests added -->

**Checklist**
- [ ] Tests added or updated; CI passes
- [ ] `docs/operator/` updated for any behaviour an operator can see
- [ ] CHANGELOG line (`sidecar/CHANGELOG.md`) for any user-visible change
- [ ] No new output can print a host, path, name or key material
- [ ] Fails closed: no new path relays data after a failed check
- [ ] No private key, real host name or address committed
