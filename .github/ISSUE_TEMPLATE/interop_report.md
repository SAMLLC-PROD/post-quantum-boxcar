---
name: Interop report
about: Tell us what Boxcar connected to (or failed to)
labels: interop
---

**Peer**: software and version (client or server, library, CDN, browser):

**Direction**: inbound (peer → Boxcar) / outbound (Boxcar → peer)

**Boxcar profile** and `classical_fallback`:

**Result**: connected / refused / error

**From the log** (`tls_accepted` or `tls_connected`): `group`, `kex`, signature algorithm; or the
`error` of `tls_handshake_failed` / `upstream_tls_failed`:

**Anything else**:
