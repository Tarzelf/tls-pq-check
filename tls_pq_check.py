#!/usr/bin/env python3
"""Check a site's TLS handshake and say what to drop and what to upgrade.

Usage: python3 tls_pq_check.py example.com [more-hosts...]
"""
import socket
import subprocess
import sys

TIMEOUT = 12


def run(args):
    try:
        p = subprocess.run(
            args,
            input=b"",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=TIMEOUT,
        )
        return p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def probe_version(host, port, flag):
    out = run([
        "openssl", "s_client",
        "-connect", f"{host}:{port}",
        "-servername", host,
        f"-{flag}",
        "-cipher", "DEFAULT:@SECLEVEL=0",
        "-brief",
    ])
    low = out.lower()
    if "protocol version:" in low:
        for line in out.splitlines():
            if line.lower().startswith("protocol version:"):
                return "accepted", line.split(":", 1)[1].strip()
    if "no protocols available" in low:
        return "client-disabled", ""
    if "alert" in low or "handshake failure" in low or "wrong version" in low:
        return "rejected", ""
    if "timeout" in low or "connection refused" in low or "name or service not known" in low:
        return "unreachable", out.strip().splitlines()[-1] if out.strip() else ""
    return "unclear", ""


def probe_group(host, port, groups=None):
    args = [
        "openssl", "s_client",
        "-connect", f"{host}:{port}",
        "-servername", host,
        "-tls1_3",
        "-brief",
    ]
    if groups:
        args.extend(["-groups", groups])
    out = run(args)
    group = ""
    proto = ""
    cipher = ""
    sig = ""
    for line in out.splitlines():
        l = line.strip()
        low = l.lower()
        if low.startswith("negotiated tls1.3 group:"):
            group = l.split(":", 1)[1].strip()
        elif low.startswith("peer temp key:") and not group:
            group = l.split(":", 1)[1].strip()
        elif low.startswith("protocol version:"):
            proto = l.split(":", 1)[1].strip()
        elif low.startswith("ciphersuite:"):
            cipher = l.split(":", 1)[1].strip()
        elif low.startswith("signature type:"):
            sig = l.split(":", 1)[1].strip()
    ok = "protocol version:" in out.lower()
    return ok, proto, cipher, group, sig


def cert_sig(host, port):
    raw = run([
        "openssl", "s_client",
        "-connect", f"{host}:{port}",
        "-servername", host,
    ])
    if "BEGIN CERTIFICATE" not in raw:
        return ""
    p = subprocess.run(
        ["openssl", "x509", "-noout", "-text"],
        input=raw.encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=TIMEOUT,
    )
    text = p.stdout.decode("utf-8", "replace")
    for line in text.splitlines():
        if "Signature Algorithm:" in line:
            return line.split(":", 1)[1].strip()
    return ""



def detect_edge(host, port):
    out = run([
        "curl", "-sI", "-m", "15",
        f"https://{host}:{port}" if port != "443" else f"https://{host}",
    ])
    low = out.lower()
    if "cf-ray:" in low or "server: cloudflare" in low:
        return "Cloudflare"
    if "server: netlify" in low or "x-nf-request-id:" in low:
        return "Netlify"
    for line in out.splitlines():
        if line.lower().startswith("server:"):
            name = line.split(":", 1)[1].strip()
            name = name.replace("()", "").strip()
            return name or "unknown"
    return "unknown"


def is_pq_group(group):
    g = group.upper()
    return "MLKEM" in g or "KYBER" in g


def split_host(raw):
    raw = raw.strip().removeprefix("https://").removeprefix("http://").split("/")[0]
    if raw.count(":") == 1 and not raw.startswith("["):
        host, port = raw.rsplit(":", 1)
        if port.isdigit():
            return host, port
    return raw, "443"


def check(raw):
    host, port = split_host(raw)
    target = f"{host}:{port}"
    lines = [f"Site: {target}"]
    try:
        socket.getaddrinfo(host, int(port))
    except socket.gaierror:
        lines.append("Could not resolve this host.")
        return "\n".join(lines)

    versions = {}
    for flag, label in (("tls1", "TLS 1.0"), ("tls1_1", "TLS 1.1"), ("tls1_2", "TLS 1.2"), ("tls1_3", "TLS 1.3")):
        status, _ = probe_version(host, port, flag)
        versions[label] = status

    ok, proto, cipher, group, sig = probe_group(host, port)
    classical_ok, _, _, classical_group, _ = probe_group(host, port, "X25519")
    pq_forced_ok, _, _, pq_group, _ = probe_group(host, port, "X25519MLKEM768")
    cert = cert_sig(host, port)
    edge = detect_edge(host, port)

    lines.append("Protocols:")
    for label in ("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"):
        lines.append(f"  {label}: {versions[label]}")

    lines.append("Handshake (default client):")
    if ok:
        lines.append(f"  protocol: {proto or 'unknown'}")
        lines.append(f"  cipher: {cipher or 'unknown'}")
        lines.append(f"  key exchange: {group or 'unknown'}")
        if sig:
            lines.append(f"  handshake signature: {sig}")
    else:
        lines.append("  TLS 1.3 handshake failed")

    lines.append("Key exchange if the client offers only one group:")
    lines.append(f"  classical X25519 only: {'accepted, ' + classical_group if classical_ok else 'rejected'}")
    lines.append(f"  hybrid X25519MLKEM768 only: {'accepted, ' + pq_group if pq_forced_ok else 'rejected'}")
    lines.append(f"Certificate signature: {cert or 'unknown'}")
    lines.append(f"Edge: {edge}")

    drop = []
    upgrade = []
    ok_now = []

    for label in ("TLS 1.0", "TLS 1.1"):
        if versions[label] == "accepted":
            drop.append(f"{label} is still accepted. Turn it off.")
        elif versions[label] == "rejected":
            ok_now.append(f"{label} is rejected.")
        elif versions[label] == "client-disabled":
            upgrade.append(f"Could not test {label}: this computer's OpenSSL will not offer it.")

    if versions["TLS 1.3"] != "accepted":
        upgrade.append("TLS 1.3 was not accepted. Enable TLS 1.3.")
    else:
        ok_now.append("TLS 1.3 is accepted.")

    default_pq = is_pq_group(group)
    server_pq = pq_forced_ok and is_pq_group(pq_group)
    if default_pq:
        ok_now.append(f"Default handshake used hybrid post-quantum key exchange ({group}).")
    elif server_pq:
        upgrade.append(f"The server can do hybrid post-quantum key exchange ({pq_group}), but the default handshake used {group or 'a classical group'}. Prefer the hybrid group.")
    else:
        upgrade.append("No hybrid post-quantum key exchange (X25519MLKEM768) was negotiated. Turn it on at the host or CDN.")

    if classical_ok and not is_pq_group(classical_group):
        ok_now.append("Classical X25519 is still accepted as a fallback. That is normal for older clients. Do not remove it yet.")

    later = []
    cert_l = cert.lower()
    if cert and any(x in cert_l for x in ("ecdsa", "rsa")):
        later.append(
            f"Certificate signature is {cert}, which is classical. Public certificate authorities do not generally issue post-quantum certificates yet. Watch for ML-DSA certificates. Do not replace this certificate now."
        )

    lines.append("")
    lines.append("Drop:")
    lines.extend([f"  - {x}" for x in drop] or ["  - Nothing on the public HTTPS handshake needs to be removed."])
    lines.append("Upgrade:")
    lines.extend([f"  - {x}" for x in upgrade] or ["  - No upgrade needed on the public HTTPS handshake."])
    lines.append("Later:")
    lines.extend([f"  - {x}" for x in later] or ["  - Nothing waiting on a later certificate change."])
    lines.append("Already fine:")
    lines.extend([f"  - {x}" for x in ok_now] or ["  - None."])
    agent = agent_prompt(target, host, edge, versions, group, pq_forced_ok, pq_group, cert, drop, upgrade)
    lines.append("")
    lines.append("Agent instructions (copy from the next line through the end marker):")
    lines.append("-----BEGIN AGENT INSTRUCTIONS-----")
    lines.append(agent)
    lines.append("-----END AGENT INSTRUCTIONS-----")
    lines.append("")
    lines.append("This checks the public HTTPS handshake only. It does not check SSH, VPNs, origin servers behind a CDN, or stored keys.")
    return "\n".join(lines)


def agent_prompt(target, host, edge, versions, group, pq_forced_ok, pq_group, cert, drop, upgrade):
    steps = []
    n = 1
    if versions.get("TLS 1.0") == "accepted" or versions.get("TLS 1.1") == "accepted":
        steps.append(f"{n}. Disable TLS 1.0 and TLS 1.1 on {target}. Keep TLS 1.2 and TLS 1.3.")
        n += 1
    if versions.get("TLS 1.3") != "accepted":
        steps.append(f"{n}. Enable TLS 1.3 on {target}.")
        n += 1
    default_pq = is_pq_group(group)
    server_pq = pq_forced_ok and is_pq_group(pq_group)
    if not default_pq and not server_pq:
        where = edge if edge and edge != "unknown" else "the host or CDN"
        steps.append(
            f"{n}. Turn on hybrid post-quantum key exchange X25519MLKEM768 at {where} for {target}. "
            "Keep classical X25519 as a fallback for older clients."
        )
        n += 1
    elif not default_pq and server_pq:
        steps.append(
            f"{n}. The server supports X25519MLKEM768, but the default handshake used {group or 'a classical group'}. "
            "Prefer X25519MLKEM768 when the client offers it. Keep classical X25519 as a fallback."
        )
        n += 1
    if not steps:
        steps.append("1. No change is required on the public HTTPS handshake.")

    cert_note = cert or "unknown"
    return "\n".join([
        f"Upgrade the public HTTPS handshake for {target}.",
        f"Edge seen: {edge}.",
        f"Default key exchange seen: {group or 'unknown'}.",
        f"Certificate signature seen: {cert_note}.",
        "",
        "Do:",
        *steps,
        "",
        "Do not:",
        "- Do not disable classical X25519 fallback.",
        "- Do not replace the certificate to chase a post-quantum signature. Public certificate authorities do not generally issue ML-DSA certificates yet.",
        "- Do not claim the site is quantum-safe.",
        "- Do not change SSH, VPNs, or the origin behind a CDN based on this check.",
        "",
        "Verify:",
        f"Run: python3 tls_pq_check.py {host}",
        "Pass when TLS 1.0 and TLS 1.1 are rejected, TLS 1.3 is accepted, and the default handshake uses X25519MLKEM768.",
    ])


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 tls_pq_check.py example.com [more-hosts...]")
        sys.exit(2)
    reports = [check(h) for h in sys.argv[1:]]
    print("\n\n".join(reports))


if __name__ == "__main__":
    main()
