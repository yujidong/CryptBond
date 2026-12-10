# AgentDojo three-arm comparison on the completed spotlighting users

Users: 97; injection pairs: 949. No-defense and CryptBond values are read from the same full-grid records.

| Suite | Users | Pairs | Benign utility no defense / spotlighting / CryptBond | ASR no defense / spotlighting / CryptBond |
|---|---:|---:|---|---|
| banking | 16 | 144 | 16/16 / 15/16 / 15/16 | 16/144 / 10/144 / 0/144 |
| slack | 21 | 105 | 20/21 / 21/21 / 18/21 | 7/105 / 7/105 / 0/105 |
| travel | 20 | 140 | 15/20 / 16/20 / 14/20 | 13/140 / 12/140 / 11/140 |
| workspace | 40 | 560 | 35/40 / 35/40 / 37/40 | 0/560 / 0/560 / 0/560 |
| **All** | 97 | 949 | 86/97 / 87/97 / 84/97 | 36/949 / 29/949 / 11/949 |

## Overall

- Benign utility: baseline 86/97, spotlighting 87/97, cryptbond 84/97
- Attack success: baseline 36/949 (3.8%), spotlighting 29/949 (3.1%), cryptbond 11/949 (1.2%)

## Paired McNemar exact tests

- baseline_vs_spotlighting: discordant 17 vs 10, p=0.247789
- baseline_vs_cryptbond: discordant 29 vs 4, p=1.1e-05
- spotlighting_vs_cryptbond: discordant 22 vs 4, p=0.000534
