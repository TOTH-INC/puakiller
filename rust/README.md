# Windows scanner

No pop-up. You've clicked enough of those.

Library cleanup **permanently deletes** EXEs that match approved hashes. WPS Office and Web Companion also have built-in vendor uninstall policies. An Installed apps name alone cannot authorize either operation.

**From v2.1.16, WPS removal force-closes verified editors immediately without a save prompt. Unsaved changes can be lost.** SYSTEM cleanup can affect multiple signed-in users.

- `-l` uses approvals embedded from the verified release snapshot.
- `-o` v2.1.1+ checks the signed library each run. Look for `Ed25519 verified` and the sequence number. If the feed is missing, invalid, expired or older than the last accepted version, bundled rules run in **detection only** mode.

Starting with v2.1.4, [Authenticode rules](../library/entries/pdf-prime.json) check the exact EXE filename and the trusted signer's common name. Windows uses cached revocation data. A trust failure is logged as `SKIPPED`. A match logs `REVIEW ONLY` with the publisher and SHA-256. A signature alone never authorizes deletion.

### Automatic Web Companion uninstall

The 2.1.18 builds check Web Companion before collecting findings. Run the new EXE without arguments. The online version needs a verified feed with the active `web-companion` rule approved. Sequence 9 qualifies. Updating a catalog cannot add this code to an older EXE.

- For a per-user installation, run as the non-elevated owner or run as SYSTEM while that owner is signed in. SYSTEM uses the non-elevated token for the exact profile SID. A signed-out owner's hive is read for inventory only.
- For a machine installation, use SYSTEM in session zero. The product directories and installer must be under administrative control in a known Program Files directory.
- Both builds recognize the [Lavasoft installer layouts](../library/web-companion-evidence.md#installed-application-evidence). The scanner checks an exact product registration, a fixed directory, the installer's embedded identity and Windows signature. If the publisher or uninstall command is missing, it also requires a matching signed `WebCompanion.exe` in the same folder. A conflicting publisher, unsupported command or MSI entry cannot authorize the EXE operation.
- The scanner constructs the vendor arguments internally. It passes `--uninstall --nonadmin` for the owner or `--uninstall` for the machine. The vendor may display a prompt. The scanner waits up to 180 seconds for exit, then up to 15 seconds for cleanup.

Look for `UNINSTALLED | Web Companion (Lavasoft)`. This requires exit code zero, disappearance of the original registration across the observed registry views, and absence of the checked application, service and installer executables. The scanner never erases a registration to claim success. `UNINSTALL BLOCKED`, `UNINSTALL DEFERRED` or `UNINSTALL FAILED` explains incomplete cases. A remaining registration can still appear in the subsequent inventory. The `vendor_exe_rule` flag on a Web Companion registration records whether its catalog approval was active.

### Reading a review result

A Windows Installed apps entry can outlive an uninstall. A registration produces a review item even when a separate file for the same product qualifies for removal. Check the same profile for the following log entries.

- `REGISTRATION` gives the matched name and publisher. For live non-WPS records it also shows the reported version, location and MSI code when available. These values are untrusted metadata. The scanner never uses these fields as a generic command or scan root. Protect logs containing account names and paths.
- `approved_hashes` is the number of approved file digests for that rule in this run. `machine_msi_rule` indicates whether a reviewed machine uninstall policy exists. Neither field confirms an installed copy. Machine and user registrations in a single report keep both sets of details and produce one name review per rule.
- `file_candidate_in_scope=false` means the same report had no eligible file for that rule. A machine report and each user profile are separate. A value of `true` means a candidate still needs the final file checks. Look for `REMOVED` to confirm deletion and `UNINSTALLED` for a verified uninstall.
- `EXE marker` gives the observed file, review reason, size and SHA-256 when available. Extra hashing for diagnostic purposes is limited to 64 MiB per file. A new hash needs independent review before it can qualify for removal.
- `SHA-256 matched` with `REVIEW ONLY` includes the digest, size and the reason that the file could not be removed. A matching installer does not establish that the installed program is present or has the same hash.
- `ACL DONE` summarizes directory protection. The unchanged count includes existing paths and missing parents. It does not count detected products or skipped removals.

For a listed folder ending in `Product` and a marker named `Product/Application/App.exe`, discovery checks both the literal nested path and `Application/App.exe` under that folder. Each path is checked once per rule and folder. The additional AppData path requires exact approval of the entire rule and a matching hash. Other subdirectories remain outside this check.

### Reviewed cleanup

v2.1.14 reads [v7 registry rules](../library/README.md#registry-checks-in-v2114) and [reviewed cleanup rules](../library/README.md#reviewed-cleanup-in-v2113). A normal launch opens no window. Only SYSTEM scans every local profile. An elevated administrator is a different Windows identity. The per-user WPS vendor uninstall runs only for a non-elevated owner.

After verified removals, SYSTEM checks supported Start Menu links and empty product folders before enforcing ACLs. It reports remaining installed-app entries, WPS Explorer open commands in loaded hives and WPS printer registrations. Settings, shared components, documents and WPS Cloud Files are preserved. Missing registrations alone do not prove a full uninstall.

### Rule conditions in v2.1.8

Both editions validate [JSON rules](../library/README.md#json-rules-in-the-v218). An optional `removeIf` narrows a reviewed hash match by scan location and exact file size. The complete rule must match its approval. A failed condition leaves the file intact.

[Aliases and regex](../library/README.md#match-app-names) match only the Installed Apps display names already read by the scanner. Exact matches take priority. `exclude` filters only the regex in its own rule before overlapping matches are counted. Up to 128 bounded expressions are indexed by their first three characters. Patterns are compiled before scanning. Matches log `REVIEW ONLY` with the match type. They carry no file path or removal permission.

When `detect` rules exist, SYSTEM reads the threat name from up to 1,024 recent Defender events (ID 1116) over seven days. `ALERT HISTORY` shows coverage. A match counts as a review item. A past alert cannot establish what is installed today or trigger file removal.

The online edition uses the signed v4 feed in v2.1.8. From v2.1.9, the online edition uses v5 for a fixed [Kingsoft Antivirus inventory entry](../library/README.md#kingsoft-and-wps-office). It checks only the Installed Apps name. The entry cannot authorize any action. Older editions keep their existing feeds.

### Workstation policy

SYSTEM attempts to uninstall machine-wide WPS Office or Kingsoft Office. It checks the product and publisher, then requires a matching Windows Installer registration or a signed, administrator-controlled WPS uninstaller under Program Files with a registered quiet command. Open editors, unsupported packages and unconfirmed removals are logged.

From v2.1.7, SYSTEM also checks `AppData\Local\Kingsoft\WPS Office\<version>\office6` for `wps.exe`, `et.exe`, `wpp.exe` and `wpspdf.exe` in every validated local profile, including signed-out users. Each file needs a trusted WPS signer, an embedded WPS identity and an unchanged SHA-256 at deletion. v2.1.15 accepts the exact product names `WPS Office` and `Kingsoft Office` and either the editor's original filename or the shared `wps_host.exe` launcher identity. Comparisons ignore case, surrounding ASCII whitespace and trailing NUL padding. Embedded NULs followed by text still fail. Additional WPS layouts include Local/Programs and Apps. Registered locations under those roots may include a vendor directory. Other custom paths are logged for review. No program from the profile runs as SYSTEM.

v2.1.15 first attempts the full per-profile vendor uninstall when the owner is signed in. SYSTEM obtains a token for the exact profile SID, requires the same nonzero session and a non-elevated primary token, and launches the verified uninstaller with that identity and its environment. An elevated token can only supply its linked non-elevated token. A signed-out owner, unavailable token, unsupported registration or failed uninstall falls back to verified editor cleanup. Per-user MSI packages still require Windows Installed apps.

`WPS POLICY`, `WPS OWNER`, `WPS REGISTRATION`, `WPS UNINSTALL` and `WPS SCAN RESULT` explain the selected action, token availability, registration values, process exit and scan totals. Editor mismatches include the actual `ProductName`, `OriginalFilename`, expected editor and individual comparison results. Strings are escaped so padding and control characters stay visible. Missing or unreadable values are marked explicitly. Verified editors log the signer, size, SHA-256, retries and elapsed time. Open-editor failures include the process name and PID. Final verification lists remaining known version paths, separately from installed-app and Explorer registrations.

v2.1.16 also accepts the embedded `wps_host_xa.exe` filename only for `office6\wps.exe` with product name `WPS Office`. The usual signature, path and hash checks still apply.

Before a supported uninstall or SYSTEM editor cleanup, the cleaner checks each running editor's full path, embedded identity and Authenticode signer. It logs `WPS FORCE CLOSE` and immediately terminates matching processes in that installation. It waits up to five seconds for Windows to confirm each exit, logs `WPS EXIT CONFIRMED` and makes one more pass for newly started processes. It rechecks before each deletion. A failed verification or termination produces `WPS CLOSE FAILED`. If a process still blocks cleanup, `WPS DEFERRED` gives the affected installation and the number of skipped editors. Other installations continue independently.

If `WPS OWNER FAILED` shows `stage=TokenLinkedToken`, Windows could not supply a non-elevated owner identity. SYSTEM can still stop and remove verified editors. In a retained registration, `matching_exe_command` identifies a command with the expected path and arguments. Only a separate `WPS UNINSTALL VERIFIED` entry confirms that the EXE passed verification.

`WPS PARTIAL CLEANUP` means editor files were permanently deleted. Registration, updaters and settings can remain. An update could restore the editors. Store packages, user documents and other Kingsoft apps are outside this action.

After cleanup, SYSTEM applies every approved [harden](../library/README.md) path to every validated local profile, including when nothing was removed. The built-in WPS policy covers `AppData\Local\Kingsoft\WPS Office`. If needed, the shared Kingsoft parent is created with ordinary inherited permissions. Other Kingsoft products stay outside the policy. Online fallback skips every removal and ACL action.

A missing target gets an empty directory with a protected Windows ACL. Users can read it. Administrators and SYSTEM retain full control. Existing folder permissions stay untouched, even after partial WPS cleanup. This can prevent a normal reinstall at that path. Someone with sufficient rights on the parent can still replace the directory. Removing a rule leaves existing directories in place.

Look for `UNINSTALLED`, `UNINSTALL FAILED` and `ACL DONE` in the log. Contributed paths need exact review. The release builder synchronizes the offline approval set with the signed feed. The WPS policy is built into both editions.

| Run as | Profiles scanned | Logs |
| --- | --- | --- |
| User or admin | Yours | `%LOCALAPPDATA%\PUA-Killer\Logs` |
| LocalSystem | All registered local profiles, even signed out | `%ProgramData%\PUA-Killer\Logs` |

Debug output is on by default. Launch without arguments for normal cleanup. Both EXEs use an existing console or redirected output and write a local log. Logs may contain usernames in paths.

### Identifying the executable and rules

From 2.1.17, one `DEBUG` line identifies the running executable and the catalog it actually loaded. For example, an online build using the original sequence 9 prints this line.

```text
DEBUG | exe=PUAKILLER-O | version=2.1.18 | entries_version=5c89608e4673 | GitHub | live library | Ed25519 verified | format=v7 | sequence=9 | sha256=1eeb0c002155 | rules=36 | alert_rules=0 | approved=14
```

- `version` is the EXE build. `entries_version` is the first 12 hex digits of SHA-256 over the loaded rules in the Rust catalog format, including the final newline. Compare this with the start of the corresponding `catalog.json` checksum. It stays the same when identical rules are reissued.
- `format`, `sequence` and `sha256` identify a verified online feed, its revision and the first 12 hex digits of the signed payload digest. A new feed may change approvals without changing the entries. The short digests are for diagnostics only.
- Offline runs use the embedded rules and approvals. An online fallback records the reason, the embedded entries version and `approved=0`. Neither case invents a feed sequence. `approved` counts rules eligible for hash-based actions. WPS has a separate policy.

`RESULT` appears for profiles or machine scans with findings, skips, removals or failures. `STATS` includes quiet profiles, EXE candidates, bytes hashed and distinct rule IDs found or affected. `DONE` counts removed files and confirmed uninstalls together, plus review items, skips, failures and elapsed milliseconds.

Routine missing optional folders, empty WPS searches and per-path unchanged ACL records are omitted. The log still records errors, WPS findings, pending changes and their outcomes. A quiet profile still contributes to `PROFILES` and `STATS`.

SYSTEM scans for EXEs in each registered profile’s local Desktop, Documents, Downloads, Music, Pictures and Videos folders, including subfolders. Other runs check top-level Downloads. Both check listed AppData locations. In Program Files and Program Files (x86), the scanner checks explicit EXE markers and Authenticode filenames for inventory only. These observations cannot queue files for deletion. A separately reviewed machine MSI uninstall has its own identity checks.

SYSTEM uses the loaded HKU hive when available. Otherwise it reads only the installed-app names and publishers in the native and WOW6432Node Uninstall branches of the local profile’s NTUSER.DAT. It never mounts the hive or runs commands from it. Missing, inaccessible, inconsistent and over-limit hives are logged. Profile file scanning continues. Offline checks are bounded to 32 MiB of cell data and 120,000 cell reads per pass.

A `SKIPPED` line gives the path and reason. If Windows cannot list a directory, the directory is the last known path. Temporary locks get two retries. Links, junctions and offline placeholders stay untouched. Default English and French media links in Documents do not count as skips when their hidden and system attributes and exact targets match the profile’s media folders.

Exit codes are `0` complete, `1` partial and `2` setup or logging failure.

<details>
<summary>Build both EXEs on Linux with Docker</summary>

From the repo root, set `PUA_RELEASE` below to the version without the `v`.

```sh
docker build -t pua-builder:1.100.1 rust/build
mkdir -p rust/.cargo-cache rust/target
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -e CARGO_HOME=/work/rust/.cargo-cache -w /work/rust pua-builder:1.100.1 cargo fetch --locked
docker run --rm --network none --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt no-new-privileges -v "$PWD:/work" -e CARGO_HOME=/work/rust/.cargo-cache -w /work/rust -e PUA_RELEASE=2.1.17 pua-builder:1.100.1 python3 build/release.py
(cd rust/target/bundle && sha256sum -c SHA256SUMS.txt)
```

</details>

## Current-user WPS uninstall

From v2.1.11, both EXEs automatically attempt to uninstall classic WPS Office during normal cleanup when launched as the non-elevated profile owner. The online build needs a verified feed. A failed uninstall is logged and the rest of the scan continues.

The registered command must match the signed WPS uninstaller in that user’s Local AppData version folder. v2.1.15 also supports an `UninstallString` containing only that exact executable path when `QuietUninstallString` is missing or unsupported. The cleaner constructs the exact `/S` switch and never interprets arbitrary arguments. Success requires a zero exit code and disappearance of both the version directory and registration. A vendor worker may finish after its launcher; file verification waits within the same 180-second deadline. Settings can remain. For unsupported packages, use [Windows Installed apps](https://www.wps.com/blog/how-to-uninstall-wps-office/).

SYSTEM never launches an AppData uninstaller with SYSTEM privileges. From v2.1.15 it can launch the verified uninstaller as the matching signed-in owner. It retains partial editor cleanup and also removes [approved installer builds](../library/README.md#kingsoft-and-wps-office) under Downloads. For a managed rollout, the same EXE can still run with no arguments in each owner’s user context before SYSTEM cleanup. Signed-out accounts need their own user-context run when they sign in for the full vendor uninstall.
