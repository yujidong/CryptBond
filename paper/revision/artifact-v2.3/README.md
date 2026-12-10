# CryptBond revision artifact v2.3

Replication package for manuscript TSC-2026-04-0534.

- [MANIFEST.md](MANIFEST.md): contents, package layout, verification commands, and exclusions.
- [EVIDENCE_INDEX.md](EVIDENCE_INDEX.md): which run stands behind each reported number.
- `manifest.json`: SHA-256 and byte count of every packaged file.

To verify without model calls, run `python eval/verify_evidence.py` and
`python eval/verify_extended_evidence.py --require-complete` from this directory.
