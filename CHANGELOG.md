# Changelog

All notable changes to ICOokForms will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- `docker-compose.yml`: PostgreSQL is published on `127.0.0.1` only (its default password must never face a network),
  both services run with `no-new-privileges`, and the `icookforms` service drops all Linux capabilities.
- Dependabot waits 7 days (`cooldown`) before proposing a new release of a dependency, action or base image.
- `.gitleaksignore` and an inline `gitleaks:allow` mark the two public test vectors that secret scanners report
  (an example JWT in a unit test, `hello world` in base64 in the RFC notes): neither is a credential.

## [0.2.0] - 2026-12-12

### Security
- Updated dependencies to fix known advisories: rustls 0.23.46 (RUSTSEC-2026-0346, -0348, -0349),
  rustls-webpki 0.103.17 (RUSTSEC-2026-0104, -0098, -0099, -0382), webpki-roots 1.0.12 (RUSTSEC-2026-0381),
  lopdf 0.47.0 (RUSTSEC-2026-0187), cookie 0.18.3 (RUSTSEC-2026-0594), time 0.3.55 (RUSTSEC-2026-0009),
  url 2.5.9 (RUSTSEC-2026-0592), serde_json 1.0.157 (RUSTSEC-2026-0649, -0650, -0659),
  libsqlite3-sys and h2 (RUSTSEC-2026-0459, RUSTSEC-2026-0258).
- Replaced yanked dependency versions: serde 1.0.230, pin-project-lite 0.2.19, printpdf 0.13.1.
- CI: every GitHub Action is pinned to a full commit SHA; workflows run with read-only permissions by default.
- Release: no crates.io token is stored in GitHub any more; publishing is done manually.

### Changed
- Docker build image: rust:1.99-alpine (the previous 1.83 image is below the MSRV).
- Minimum supported Rust version raised from 1.83 to 1.90 (printpdf 0.13 needs `f32::round` in const fn, stable since 1.90).

## [1.0.0] - 2025-11-01

### Added
- 🎉 **Initial release** of ICOokForms - The World's Reference Cookie Audit Software
- 🔍 **Cookie Scanner** - HTTP/HTTPS scanning with reqwest + rustls
- 📜 **RFC 6265 Parser** - 100% compliant cookie parsing
- 🔒 **Security Analyzer** - Detection of 8 vulnerability types:
  - XSS (Cross-Site Scripting)
  - CSRF (Cross-Site Request Forgery)
  - Session Hijacking
  - Man-in-the-Middle (MITM)
  - Cookie Tampering
  - Session Fixation
  - Weak Cryptography
  - Missing Security Headers
- 📋 **Compliance Checker** - Support for 7 major regulations:
  - GDPR (EU)
  - CCPA/CPRA (California)
  - LGPD (Brazil)
  - POPIA (South Africa)
  - PIPEDA (Canada)
  - PDPA (Singapore)
  - ePrivacy Directive (EU)
- 🎯 **Tracking Detector** - Identification of 50+ tracking vendors
- 📊 **Professional Reports** - JSON, CSV, HTML, PDF export formats
- 💾 **Storage System** - SQLite database + LRU cache
- 🎨 **CLI Interface** - Rich terminal UI with colors and progress bars
- 🔐 **Cryptographic Utilities** - SHA256, SHA512, HMAC, Base64
- 🧪 **Comprehensive Testing** - 200+ unit tests, integration tests, benchmarks
- 📚 **Complete Documentation** - 6 technical documents (210KB)
- 🐳 **Docker Support** - Production-ready Dockerfile and docker-compose
- 🔄 **CI/CD** - GitHub Actions workflows for testing, release, and coverage
- ⚡ **High Performance** - Async/await, zero-copy parsing, concurrent analysis
- 🌍 **Multi-platform** - Linux, Windows, macOS, ARM support

### Security
- CVSS v3.1 scoring for vulnerabilities
- OWASP Top 10 coverage
- CWE/SANS Top 25 coverage
- Automatic security audit in CI/CD

### Performance
- Parser: <100μs per cookie
- Scanner: Async concurrent requests
- Analyzer: Parallel batch processing
- Cache: LRU with TTL for optimization

### Documentation
- Project Vision & Architecture
- RFC 6265 Standards Reference
- Security Vulnerabilities Guide
- Compliance (GDPR/CCPA) Guide
- Rust Architecture Documentation
- Testing Guide

## [0.1.0] - 2025-10-30

### Added
- Initial project structure
- Core types and error handling
- Basic cookie parsing prototype

---

## Version Naming Convention

- **Major (X.0.0)**: Breaking changes, major features
- **Minor (1.X.0)**: New features, backward compatible
- **Patch (1.0.X)**: Bug fixes, security patches

## Links

- [Homepage](https://github.com/guillaume-piron-dev/ICookForms)
- [Documentation](https://github.com/guillaume-piron-dev/ICookForms/tree/main/docs)
- [Issue Tracker](https://github.com/guillaume-piron-dev/ICookForms/issues)
- [Releases](https://github.com/guillaume-piron-dev/ICookForms/releases)

[Unreleased]: https://github.com/guillaume-piron-dev/ICookForms/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/guillaume-piron-dev/ICookForms/releases/tag/v1.0.0
[0.1.0]: https://github.com/guillaume-piron-dev/ICookForms/releases/tag/v0.1.0
