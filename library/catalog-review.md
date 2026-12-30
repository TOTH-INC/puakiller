# PUA Killer catalog review

Reviewed on 30 December 2026 against the [signed sequence 9 snapshot](https://github.com/TOTH-INC/puakiller/blob/v2.1.16/library/signed-v7.json). The source contains 39 rules after this review. Of the original 36, 16 changed and 20 stayed intact. Three new rules separate installers and service files from the original entries.

The 14 existing file approvals cover 27 SHA-256 values. The additional 13 values below are **proposed detections**. This review grants no deletion, uninstall or ACL permissions. The publisher requires a separate decision on each changed rule. A running online EXE uses the rules and approvals from its verified feed. Check the [version and feed fields](../rust/README.md#identifying-the-executable-and-rules) before comparing outcomes.

## What happened to Web Companion

Sequence 9 includes both hashes from [the Web Companion evidence record](web-companion-evidence.md). One identifies an installer. The other, `d9d0550ae82c…`, is associated with installer code and has no confirmed installed filename. An Installed Apps record alone provides neither an approved file nor a verified uninstall identity. A stale record and an installed copy outside the checked locations can give the same result.

The scanner checks the [application path](https://tria.ge/240126-r5jwmsgab8/behavioral1) under `Lavasoft/Web Companion/Application` and the new rule checks four service paths. Sequence 9 has no reviewed Web Companion machine MSI policy. The 2.1.18 scanner adds a separate [built-in EXE uninstall](../rust/README.md#automatic-web-companion-uninstall) for verified Lavasoft installations. Its operation requires approval of the active Web Companion rule and runs before file inventory. Removing an installer from Downloads alone does not uninstall a program.

## Proposed hash detections

Each linked JSON file lists the complete SHA-256 values. Digests were compared with published metadata. No PUA samples were downloaded, executed or independently authenticated. A report associates specific bytes with a file. It cannot establish that every version or every file with that name is unwanted.

| Rule | Digests | Matching limits and evidence |
|---|---:|---|
| [BitCleaner](entries/bit-cleaner.json) | 1 | Only `BitCleaner.exe` matches the [reported file](https://any.run/report/618cb181d6945cee6566612a14f0e8896c889a98554b5b6a3d2e2d0a8a78dbfd/df36c315-239a-46bf-b904-2b212cacfc9c). The [Tasker file](https://www.advanceduninstaller.com/BitCleaner-520b77b97b07d827f94258ed78503b0c-application.htm) is a marker. See [family classification](https://www.malwarebytes.com/blog/detections/pup-optional-bitcleaner). |
| [ConvertMate](entries/convert-mate.json) | 1 | Require the [reported ConvertMate.exe](https://any.run/report/7744b67501a840ba687c641b01e9924d40a034b02582e0f233174e11a85480d3/865050e5-ab1c-4c8a-9905-14a7da2958ce) filename. |
| [KitchenCanvas installer](entries/kitchen-canvas-installer.json) | 1 | New installer rule. The [campaign analysis](https://blog.gdatasoftware.com/2026/08/38468-projextor-abusing-electron) and [sample metadata](https://www.unpac.me/results/1c5c635b-ec58-42fb-9d61-87937845bafc) support a variable filename. Require installer scope and exactly 7,053,048 bytes. Feeds v1–v3 omit this rule and keep the original KitchenCanvas detection. |
| [ManualFinder](entries/manual-finder.json) | 1 | Require [ManualFinderApp.exe](https://expel.com/blog/you-dont-find-manualfinder-manualfinder-finds-you/). [Sophos](https://www.sophos.com/en-us/blog/tamperedchef-serves-bad-ads-with-infostealers-as-the-main-course) documents the product path. The rule's other names remain review markers. |
| [OneStart.ai](entries/one-start-ai.json) | 3 | Require `onestart.exe`. [Expel](https://expel.com/blog/the-history-of-appsuite-the-certs-of-the-baoloader-developer/) lists two digests. [Triage](https://tria.ge/251016-yb7tyatmt7/behavioral1) lists a third and the shorter `OneStart/onestart.exe` layout. Discovery stays within existing scan roots. Exact display names now resolve to this rule. |
| [PDFEditor](entries/pdf-editor.json) | 1 | Match only the [PDFEditor.exe digest](https://expel.com/blog/you-dont-find-manualfinder-manualfinder-finds-you/). The generic filename by itself creates no finding. Separate installers and MSI files are excluded. |
| [Pulse Browser](entries/pulse-browser.json) | 1 | Require `pulsebrowser.exe`. The [first](https://tria.ge/260320-mc9jdadt7x/behavioral1) and [second](https://tria.ge/260611-wmhyvabx6q/behavioral1) reports list the same inner executable. |
| [RelevantKnowledge](entries/relevant-knowledge.json) | 1 | Only [rlvknlg.exe](https://tria.ge/261224-y6xx8aes9t/behavioral1) matches the digest. The 32-bit and 64-bit variants are markers only. See [family classification](https://www.malwarebytes.com/blog/detections/pup-optional-relevantknowledge). |
| [Wave Browser](entries/wave-browser.json) | 1 | Require [wavebrowser.exe](https://tria.ge/241027-dgby8stfjl/behavioral1) without a space. Check the [WaveBrowser](https://www.advanceduninstaller.com/WaveBrowser-b9f15a28f074b9c604e9cfbb5a64f39f-application.htm) and [Wavesor Software](https://www.advanceduninstaller.com/WaveBrowser-7b23250763481a3d431825fbc5f3a2ca-application.htm) layouts within existing roots. |
| [Wave Browser installer](entries/wave-browser-installer.json) | 2 | New rule limited to `Wave Browser.exe` with a space, from the [first](https://tria.ge/241027-dgby8stfjl) and [second](https://tria.ge/250725-dfjbxsgq3s/behavioral1) reports. No AppData folders. |

## Updated name and path detections

These nine rules do not contain removal hashes. Existing folders that lacked markers, hashes and signer checks could never produce a file finding. This review addresses all ten affected entries across the two tables.

| Rule | Change and scope |
|---|---|
| [EpiBrowser](entries/epi-browser.json) | Also check [EpiBrowser/epibrowser.exe](https://tria.ge/250411-jvvldstm19/behavioral1) beneath EPISoftware. No generic setup filename. |
| [Mindspark](entries/mindspark.json) | Remove an unused folder and add the exact IE product names for [BabyNameReady](https://forums.malwarebytes.com/topic/247089-removal-instructions-for-babynameready/), [Internet Speed Tracker](https://forums.malwarebytes.com/topic/215989-removal-instructions-for-internetspeedtracker/) and [MyFunCards](https://forums.malwarebytes.com/topic/250022-removal-instructions-for-myfuncards/). |
| [OneStart](entries/one-start.json) | Keep both legacy folder markers. Remove the duplicate registration which could hide the OneStart.ai rule. |
| [OpenBook](entries/open-book.json) | Require the [OpenBook.exe layout](https://www.processchecker.com/file/OpenBook.exe.html) for a file finding. The name is ambiguous and can identify legitimate software. |
| [PC Accelerate Pro](entries/pc-accelerate-pro.json) | Check [PCAcceleratePro.exe](https://www.bleepingcomputer.com/startups/29024/PCAcceleratePro.exe/) in the spaced and unspaced product folders. |
| [PC HelpSoft PC Cleaner](entries/pc-helpsoft-pc-cleaner.json) | Check [PCCleaner.exe](https://www.geekstogo.com/forum/topic/371933-removal-instructions-for-pc-cleaner/) and [PCCNotifications.exe](https://any.run/report/5c6ca5d7901130c415c50e11600733f48d83e9324a5d855348f49060eff5470b/22a27a16-97a7-4ffb-990c-9a3fbcaa7b66) in the PC Cleaner folder. |
| [Shift Browser](entries/shift-browser.json) | Check only the [documented chromium subdirectory](https://github.com/ZER0Nep/puakiller/blob/25f5592a3277aba37b3c134f8074bcbd7c8fe3f5/PUAKILLER-LOCAL.ps1#L280) for `shift.exe`. A generic Shift registration still does not match. |
| [WebBar](entries/web-bar.json) | Add the [wbsvc.exe marker](https://www.bleepingcomputer.com/virus-removal/remove-web-bar) inside the product directory. |
| [Web Companion services](entries/web-companion-services.json) | New rule for two Application executables and the x64 and win32 DCIService paths in [EchoTrail](https://echotrail.io/insights/package/web-companion/). [ANY.RUN](https://any.run/report/beb020a6944a81c1585afd4417e697529350f6ade5323927b708d1d5c04ad3ea/4c96a44e-cb3b-48c5-aeb7-46c1930a9313) also records the assistant service. The original approved rule is unchanged. |

## Retained rules

The approved rows match the signed sequence 9 catalog and the offline approval baseline. Twenty of their digests match the [earlier scanner source](https://github.com/ZER0Nep/puakiller/blob/25f5592a3277aba37b3c134f8074bcbd7c8fe3f5/PUAKILLER-LOCAL.ps1). Five more come from the [InstallCore report](https://www.enigmasoftware.com/installcore-removal/). The two Web Companion files are documented separately above. The existing 15 approved directory paths and the separate WPS path are unchanged.

| Rule | Approved digests | Reason to retain the scope |
|---|---:|---|
| [Artificius Browser](entries/artificius-browser.json) | 1 | Vendor and product directories already include updater and browser markers. |
| [Document Transform](entries/document-transform.json) | 1 | Both spelling variants are covered. Only the reviewed Roaming directory has an ACL rule. |
| [GooPDF](entries/goo-pdf.json) | 2 | Shared filenames with My PDF Software require independent product and digest checks. |
| [InstallCore](entries/install-core.json) | 5 | Direct EXE checks already work without a marker. Retain the exact registration names. |
| [JustAskJacky](entries/just-ask-jacky.json) | 1 | Existing exact executable marker, digest and Local path. |
| [My PDF Software](entries/my-pdf-software.json) | 1 | Preserve both executable names and the approved product folder. |
| [OneBrowser](entries/one-browser.json) | 1 | Keep `OB` as a folder only. Both reviewed OneBrowser ACL locations remain covered. |
| [OneLaunch](entries/one-launch.json) | 1 | Tray and proxy markers remain separate from removal evidence. |
| [PC App Store](entries/pc-app-store.json) | 1 | The service and main executable are already covered as markers. |
| [PDF Spark](entries/pdf-spark.json) | 8 | Retain all eight digests and both product folder names. |
| [PDFView](entries/pdf-view.json) | 1 | Keep the exact `PDFView.exe` filename requirement. |
| [SolidDocuments](entries/solid-documents.json) | 1 | Keep the application marker and existing Programs scope. |
| [UFile](entries/u-file.json) | 1 | Direct hash checks work without an ambiguous filename marker. |
| [Web Companion](entries/web-companion.json) | 2 | No verified machine MSI identity. Service inventory uses a separate rule. |
| [Kingsoft Antivirus](entries/kingsoft-antivirus.json) | 0 | Exact-name inventory only. The product is outside WPS cleanup. |
| [KitchenCanvas](entries/kitchen-canvas.json) | 0 | Keep the installed executable marker separate from installer evidence. |
| [ManualzPDF](entries/manualz-pdf.json) | 0 | Require the named file and trusted publisher. Signature matches remain review only. |
| [PDFPrime](entries/pdf-prime.json) | 0 | Same signature safeguards, with an independent product filename. |
| [ProOneStartHub](entries/pro-one-start-hub.json) | 0 | Retain both branded names. Installer MSI evidence does not establish an EXE digest. |
| [WPS Office](entries/wps-office.json) | Separate policy | Preserve the [verified editor and installer checks](wps-evidence.md), publisher restrictions and shared Kingsoft data. |

## Verification

The catalog tests check that each exact registration maps to its own rule, that each configured folder has an active file check and that an unapproved digest produces no file action. Synthetic EXE fixtures exercise the application layouts under both profile and machine roots. Wrong filenames, wrong sizes and unrelated directories remain ineligible. Run the tests and the release build using the [Windows scanner build instructions](../rust/README.md).
