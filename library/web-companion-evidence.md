# Web Companion hash evidence

Research checked on 30 December 2026 for [web-companion.json](entries/web-companion.json).

## Added sample

| Field | Reported value |
| --- | --- |
| SHA-256 | `d9d0550ae82c13690ff475d053941151ea052becb08d628f19e43a394a97de82` |
| SHA-1 | `c5b9a1817b2ea3ffe28f6c6b4bada60a9c498eb6` |
| MD5 | `4ad361faecfd353cea09f30fe4ffea19` |
| Size | 485,528 bytes |
| Type | .NET EXE |
| Submitted filename | SHA-256 only; original filename unavailable |
| Product association | Lavasoft Web Companion, inferred from embedded product and registry strings |
| ProductName / OriginalFilename / version | Not supplied by the accessible report |
| Authenticode publisher / trust | Not verified |
| Report verdict | Suspicious, score 70 |
| Antivirus results | 0 malicious and 0 suspicious out of 24 engines |
| Report update | 2 December 2026, 03:47:49 UTC |

The [Hybrid Analysis report](https://hybrid-analysis.com/sample/d9d0550ae82c13690ff475d053941151ea052becb08d628f19e43a394a97de82) contains the exact SHA-256 in its structured sample metadata. Its static findings include the Lavasoft Web Companion registry branch, its WebProtection subkey, Lavasoft logging identifiers and an installer error about an extracted MSI missing the WebCompanion application executable. Together these support association with Web Companion installer code. They do not establish the submitted file's original filename, signed publisher or installed location.

The report has no dynamic sandbox result. Its API and string findings are static indicators, not proof that the sample executed those actions. The antivirus results do not independently classify this exact sample as PUA. [Malwarebytes classifies the WebCompanion family as potentially unwanted](https://www.malwarebytes.com/blog/detections/pup-optional-webcompanion), describing bundling and changes to browser search settings. That family classification is separate from the sample report verdict.

The requested hash is added to the existing Web Companion rule without guessing additional names, paths, metadata gates or installer signer records. Its existing discovery scope still applies. The hash identifies only these exact bytes and does not provide complete Web Companion removal coverage. The report's byte count is recorded here as evidence, not as a new rule-wide size condition that would exclude the older hash.

No executable was downloaded or executed, no local sample was rehashed, and no new Authenticode verification was performed. Triage returned no public matching report; VirusTotal exposed only its application shell; the Gridinsoft hash page returned HTTP 410. The source change leaves generated catalogs, signed feeds and the offline approval baseline to the publisher. Normal publication must validate and review the changed rule before it can authorize removal.

## Retained sample

`be2a29b717564c78912fe6caab8a0d2f9484ef705fc23ca165550f522436a9fe` remains in the rule. The [Triage report](https://tria.ge/260910-kjdn6sak2y) lists it as the inner target `WebCompanionInstaller.exe`; the outer archive has a different hash. Its historical source is the [original rule](https://github.com/ZER0Nep/puakiller/blob/25f5592a3277aba37b3c134f8074bcbd7c8fe3f5/PUAKILLER-LOCAL.ps1#L302).
