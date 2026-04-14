# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Core cryptographic layer with HMAC-SHA256 signatures
- Intent-bound token authorization system
- FUSE filesystem interception layer
- Python SDK client
- Command-line interface (CLI)
- OpenClaw integration module
- Comprehensive test suite
- Docker deployment support

### Security
- Replay attack prevention via nonce tracking
- Thread-safe nonce management
- Path traversal protection
- Tamper-proof token verification

## [0.1.0] - 2026-04-07

### Added
- Initial release
- Core intent-bound token system
- Basic FUSE filesystem support
- Python SDK
- CLI tools
