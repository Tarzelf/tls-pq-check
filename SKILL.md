---
name: tls-pq-check
description: >-
  Use when asked to check a website's TLS handshake and say which protocols to
  drop and whether post-quantum key exchange needs to be turned on.
---
# TLS and post-quantum handshake check

Point the checker at a site. It reports which TLS versions the server accepts, which key exchange the handshake used, and the certificate signature. Then it says what to drop, what to upgrade now, and what to leave for later.

It checks the public HTTPS handshake only. It does not check SSH, VPNs, an origin server behind a CDN, or stored keys.

## Run it

The checker is `tls_pq_check.py` in this skill's folder.

```bash
python3 tls_pq_check.py example.com
python3 tls_pq_check.py example.com another.com host:8443
```

Needs `openssl` 3.5 or newer, so the client can offer `X25519MLKEM768`. If OpenSSL cannot offer TLS 1.0 or TLS 1.1, the report says `client-disabled` for those versions. Do not treat that as the server rejecting them.

## How to read the result

- **Drop:** TLS 1.0 or TLS 1.1 is still accepted. Turn those off.
- **Upgrade:** TLS 1.3 is missing, or the server does not negotiate hybrid post-quantum key exchange (`X25519MLKEM768`). Turn that on at the host or CDN.
- **Later:** the certificate signature is classical (ECDSA or RSA). Public certificate authorities do not generally issue post-quantum certificates yet. Do not replace the certificate now.
- **Already fine:** TLS 1.0 and 1.1 rejected, TLS 1.3 accepted, and the default handshake used the hybrid post-quantum group.

Classical X25519 being accepted as a fallback is normal for older clients. Do not recommend removing it.

## Report back

Give the site, the negotiated key exchange, and the Drop / Upgrade / Later lines. Do not claim SSH, VPN, or origin security from this check.

## Agent instructions in the output

The CLI prints a block between `-----BEGIN AGENT INSTRUCTIONS-----` and `-----END AGENT INSTRUCTIONS-----`. That block is written so it can be pasted to an AI agent. It says what to change on that site, what not to change, and the command to re-run to verify.

