# F readiness HF1 — ZIP filename compatibility recovery

Status: AUTHORED; portable tooling tests passed, physical-host recovery pending. No new application source or product test identity. No native launch, capture, guest execution, G: access or operational approval.

## Incident and causal limits
Original package SHA-256 `DCB0392405A6C86959AFFC41F83B81EEF6DB574564189A42AC498CF01BC232E3`.
Original blocked archive SHA-256 `2C212754C1ECDB0EA273C33914DB7E7DF6CBD7F667C57A78D005E6E08E53F691`; CRC and manifest 1/1 pass. Receipt SHA-256 `8C984E56B7A8405F33450D9F33F3F5086BF1C7DD3F79FF6293AA177F01802B1E`. No source or host observation, no product tests. The host receipt records only ValueError. Portable reproduction with Python 3.13 ZIP-name sanitization changed to Windows-style behavior fails at `native manifest coverage`. This confirms a concrete compatibility defect; the exact original Windows assertion is not known.

## Correction and boundary
Use ZipInfo.orig_filename for exact historical member identity and a ZipInfo object for reads. Reject duplicate raw names, ambiguous separator-normalized names and unsafe logical components. Never extract nested historical evidence. Preserve exact SHA-256 pins, counts, CRC, member bytes, events, scope and all authority flags. HF1 archives the original blocked receipt, verifies all new package payloads and emits bounded failure stage and reason codes. Explicit UTF-8 PowerShell output avoids a separate locale-dependent decoding problem. Physical-host source/metadata checks retain their original scope; no operational authority is granted.

## Measured tooling changes
Original runner 10727 bytes / 129 lines; corrected runner 14681 bytes / 185 lines; difference +3954 bytes / +56 lines. New portable tooling tests 3259 bytes / 56 lines, 9/9 passed in Python 3.13.5 Linux; simulated filename normalization is not actual Windows execution. Test inventory: see Test-F-Readiness-HF1.py and Portable-ToolTests.log. Product regression remains 15,092 historical Windows + 796 CLI = 15,888; zero new product tests. Historical native 15/15 + nested 11/11 and E 3-member archive remain exact. SourceTermination Unverified; full NQ2, operational originals, independent review, evaluator consumption integration and G: transfer remain open.

## Recovery and publication
Use fresh C: extraction and the supplied HF1 runner, not the original runner. If blocked, retain and upload the new ZIP with stage/reason. No automatic retry. Append host result and independent acceptance to the draft PDFs before closure and documentation-only branch publication. Earlier pages remain historical at their original cutoff.
