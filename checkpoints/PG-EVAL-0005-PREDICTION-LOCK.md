# PG-EVAL-0005: H1 prediction lock (before judge)

The [H1 preregistration](PG-EVAL-0004.md) predates observations. The collector and prediction driver were committed at `9628aa48475fd497d210b72298710cf397c1bb82` before launching either workflow. The first three-process batch returned exit 0 from the driver and produced nine views. There was no prior H1 run and no scored finding at this lock. An expected broken XML reference returned code 3, not an infrastructure failure. Comparator sources and original family asset bytes are unmodified. Only the commitments below, not the private records, are in version control.

| Canonical UTF-8 artifact (no final newline) | Bytes | SHA-256 |
| --- | ---: | --- |
| Child receipts and supervisor checks | 2430 | `7439c2e7f159906c39fe84f4caedac8d6955362b8ae4d71b4f936c27a4e9ae0d` |
| Normalized inputs | 11248 | `6c4ae0eb3a3ccfe4fc124879ad7800ae4d35f82db9ee2598e3bd6b9d0a47a702` |
| Both predictors' committed findings | 6643 | `3e2ed24d53ab85d742e378761af3a9c0f4123b817618e4773516d4c0aea1281f` |
| Three-artifact seal | 254 | `638586f84a0d76045c9d4dfd6b67c06e0faf79e86cf65a0b2649996033c977e0` |

Exact raw-receipt digests (and hence seal) may change on reproduction: the original worker's elapsed time is private audit metadata. Normalized input uses sequence as the order placeholder, not raw time. File hashes detect changes relative to this commit, not provenance authentication.
