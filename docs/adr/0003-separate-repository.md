# ADR 0003 · Separate V2 repository

The Owner approved moving V2 to `GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2` on 2026-11-19 in PlanVersion v2 addendum A2. V1 continues on `GOGO-LABS-VN-CO-LTD/GoGo-Agentic` `master`. The closed GOGO-LABS-VN-CO-LTD/GoGo-Agentic#220 and its branch `feature/GOGO-168-v2-foundation` preserve the original G1 evidence. The V2 port comes from `d1f7cb7f0ed15c1b7c143a45dcb13d7a629f7974`, including F-01 through F-11.

- The V2 workspace lives at the repository root with records under `docs/`. CI verifies the V2 candidate SHA. The language lock allows zero tracked handwritten JavaScript or suffixless Node scripts from the first change.
- The transferred V2 issues are #1–#41. Subtract 166 from the historical V2 issue number. Epic #1 tracks the 40 tasks and each V2 task number is one less than its issue number. Use a repository-qualified issue reference for V1, such as GOGO-LABS-VN-CO-LTD/GoGo-Agentic#219.
- V1 is a pinned reference for offline checks. Commit the path, blob and mode snapshot at `0072f727f6265d308c0bf15241d637fa787469d3` and the first-parent list through the registered watermark. Use the separate local-clone advisory to identify changes beyond that point.
- V2 history starts at `08828ed`. Use current V2 issue numbers in branch names and commit references, for example `feature/GOGO-2-v2-foundation` and `Refs #2`. Cite the source SHA in port commit messages. Group PRs target `develop`. Final Opus review precedes the Owner-approved release merge to `master`. CI, database integration and independent review evidence bind to the new V2 candidate.

## Dispositions

| Decision record | PM | Architect | Security | Owner |
| --- | --- | --- | --- | --- |
| ADR 0003, separate V2 repository | Accepted — Owner, 2026-11-19 | Accepted — Owner, 2026-11-19 | Accepted — Owner, 2026-11-19 | Accepted — Owner, 2026-11-19 |

The Owner signed all four roles on 2026-11-19 after reviewing the record (decisions-log entry "ADR 0001–0003 ký").
