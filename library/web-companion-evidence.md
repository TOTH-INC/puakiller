# Web Companion evidence

Research checked on 30 December 2026 for [web-companion.json](entries/web-companion.json).

## Installed application evidence

The [2.1.18 uninstall policy](../rust/README.md#automatic-web-companion-uninstall) uses fixed operations for registered installations. These public observations establish candidate layouts and identities. Every candidate still requires validation against the files on the machine.

| Scope | Observed location and arguments |
|---|---|
| Per-user | Under Roaming AppData, the `Lavasoft\Web Companion\Application` directory can contain [WebCompanionInstaller.exe](https://www.advanceduninstaller.com/Web-Companion-b22245ee6e93c14fe5df9ebe5f33bf23-application.htm), [WebCompanion-Installer.exe](https://www.advanceduninstaller.com/Web-Companion-513207dcf842b4da8adcc8d3b03729aa-application.htm) or [WCInstaller.exe](https://www.advanceduninstaller.com/Web-Companion-af6e95bfdee3b0b23b388d43d1d5d17c-application.htm). Each example uses `--uninstall --nonadmin`. The built-in policy also checks the same literal path in Local AppData. |
| Machine | Under Program Files (x86), [older](https://www.advanceduninstaller.com/Web-Companion-59332be92333d29955a591cf7f28e18b-application.htm) and [newer](https://www.advanceduninstaller.com/Web-Companion-3a1fe25e57d44acd19304e4134d2ea00-application.htm) installations use the same subdirectory and `--uninstall`. A [language suffix](https://www.advanceduninstaller.com/Web-Companion-9aa32d821c19d3331fd4f43d2a2df2a2-application.htm) can appear in the registration. The launcher omits that suffix. |

[Installer resource metadata](https://www.freefixer.com/library/file/WcInstaller.exe-282514/) and an [independent sample report](https://any.run/report/2c3af025ba5ebbd5b5138cd86d8a635521dfa3a83c30bca6f478a80ba4b5f1cc/0355a3ee-a928-4a51-8849-b4abd013df26) show the product name `Web Companion Installer` and original filename `Installer.exe`. The [older](https://www.freefixer.com/library/file/WebCompanion.exe-147511/) and [newer](https://www.freefixer.com/library/file/WebCompanion.exe-320715/) main applications identify as `Web Companion` or `WebCompanion` and have the original filename `WebCompanion.exe`.

The exact signer names come from [EchoTrail's installation inventory](https://echotrail.io/insights/package/web-companion/), [WCInstaller.exe](https://threatinfo.net/files/WCInstaller.exe-56fb5465136dde995ba5d569693f4c19), [WebCompanionInstaller.exe](https://threatinfo.net/files/WebCompanionInstaller.exe-4c065bcc384f38412dd5cbf5909d0a54), [FreeFixer](https://www.freefixer.com/library/file/WcInstaller.exe-282514/) and [an older Lavasoft certificate](https://www.herdprotect.com/webcompanion.exe-ed988042dabdea1dabdd54475459f1bc5cfe94ff.aspx). A reported name does not establish local trust. Windows must verify the pinned installer and its certificate chain. Incomplete registrations require the same signer on the main application. EchoTrail also documents the service locations checked after exit.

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
