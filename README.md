# tls-pq-check

A command-line check for a website's public HTTPS handshake. Point it at a site and it tells you which TLS versions are accepted, which key exchange was used, and what to drop or upgrade.

It also prints a block of instructions you can paste to an AI agent. The block says what to change, what not to change, and how to verify the result.

## Use it

```sh
python3 tls_pq_check.py example.com
python3 tls_pq_check.py example.com another.com
```

Needs Python 3 and OpenSSL 3.5 or newer, so the client can offer the hybrid post-quantum group `X25519MLKEM768`.

## What it reports

- Whether TLS 1.0, 1.1, 1.2 and 1.3 are accepted
- The key exchange on the default handshake
- Whether the server accepts classical X25519, hybrid `X25519MLKEM768`, or both
- The certificate signature
- Which edge answered, such as Cloudflare or Netlify

Then three lists:

- **Drop:** old TLS versions that are still accepted
- **Upgrade:** TLS 1.3 or hybrid post-quantum key exchange that is missing
- **Later:** the certificate signature is still classical. Leave it until certificate authorities issue post-quantum certificates.

## Agent instructions

Between `-----BEGIN AGENT INSTRUCTIONS-----` and `-----END AGENT INSTRUCTIONS-----` is a short brief for an agent:

- what to change on this site
- what not to change, including the classical X25519 fallback and the certificate
- the command to run again to verify

## Limits

This checks the public HTTPS handshake only. It does not check SSH, VPNs, an origin server behind a CDN, or stored keys.

## Agent skill

`SKILL.md` is the same checker written as a skill an agent can load.

## License

MIT
