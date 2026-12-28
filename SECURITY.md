# Security Policy

## Scope & Assurance Status

**Adamant** is a clean, zero-dependency ISO C11 reference implementation covering:

- **NIST PQC standards**: `ML-KEM` (FIPS 203), `ML-DSA` (FIPS 204), `FN-DSA` verification (FIPS 206)
- **Stateful Hash-Based Signatures**: `LMS`/`HSS` (RFC 8554 / SP 800-208) and `XMSS`/`XMSS^MT` (RFC 8391 / SP 800-208) with BDS acceleration, NVSRAM write-ahead persistence, and optional FRNG reseeding
- **Experimental / educational prototypes**: `Aigis-Enc`, `LAC`, and compact `SCloud+` (clearly marked non-finalized)

Before deploying Adamant in high-assurance production HSMs or regulated environments:

1. Conduct an independent cryptographic and implementation audit.
2. Validate constant-time execution and apply platform-specific side-channel (SPA/DPA/EM) and fault-injection countermeasures.
3. Ensure a certified hardware TRNG/DRBG backs `pqc_randombytes()` and any FRNG hook.
4. For stateful HBS (`LMS`/`HSS`/`XMSS`/`XMSS^MT`), **always** register an atomic non-volatile persistence hook before signing so OTS state is never reused after power loss or rollback.

## Reporting a Vulnerability

If you discover a security vulnerability, memory safety bug, or cryptographic correctness issue in Adamant, **please do not open a public issue**.

Instead, please report it privately via:

- **GitHub Security Advisories** (preferred once published), or
- **Email**: `bravotth@gmail.com`

Please include:

- Affected algorithm / file / commit hash
- Minimal reproduction steps or test vector (C snippet or hex inputs)
- Expected vs. actual behavior and potential security impact

We aim to acknowledge reports within **72 hours** and coordinate a fix before public disclosure.

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |
