# 🦈 MEGALODON DEEP SCAN — Post-Quantum Internet Scorecard

**Who is ready for the quantum era? Scan the internet and find out.**

*By sectio-aurea-q | MEGALODON Research Program*

## What This Does

Scans websites for their post-quantum cryptography readiness and generates a public scorecard with grades from A+ (quantum-ready) to F (critically insecure). Like SSL Labs, but for the quantum era.

## Grading System

| Grade | Meaning |
|-------|---------|
| **A+** | Post-quantum key exchange active (ML-KEM/Kyber) + TLS 1.3 + AEAD |
| **A** | Excellent — TLS 1.3, AEAD, forward secrecy, but no PQ yet |
| **B** | Good — Acceptable security, room for improvement |
| **C** | Fair — Weak configurations detected |
| **D** | Poor — Significant security issues |
| **F** | Fail — Critical vulnerabilities |

## Quick Start

```bash
cargo build --release

# Scan top 10 websites
./target/release/megalodon-deepscan scan --targets top10

# Scan top 50 websites
./target/release/megalodon-deepscan scan --targets top50

# Scan tech companies
./target/release/megalodon-deepscan scan --targets tech

# Scan banks
./target/release/megalodon-deepscan scan --targets banks

# Deep scan a single target
./target/release/megalodon-deepscan deep --target google.com

# Scan custom list
echo "example.com\ntest.com" > targets.txt
./target/release/megalodon-deepscan scan --targets targets.txt
```

## Output

- Terminal scorecard with rankings, grades, and PQ status
- HTML report with dark-themed dashboard
- JSON raw data for further analysis
- Verdict on global post-quantum readiness

## Scoring

| Component | Max Points |
|-----------|-----------|
| TLS Version (1.3 = 30) | 30 |
| Post-Quantum Key Exchange | 25 |
| AEAD Cipher Suite | 20 |
| Forward Secrecy | 15 |
| Certificate Quality | 10 |
| **Total** | **100** |

Post-quantum key exchange is worth 25% of the total score — the single biggest differentiator.

## License

MIT

## Author

sectio-aurea-q | meg.depth@proton.me | MEGALODON Research Program
