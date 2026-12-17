# Capture backend options if no official WinDivert driver loads

Task M0-02. Research only; no code was written and no driver was loaded.

## How to read this document

- Every source was opened on **13 December 2026**. A claim ends with a key such as [M1] or [W3] that points to the source list in section 12, where each entry has its link and the date read.
- **(inference)** marks a conclusion of mine that no source states. Treat it as unverified.
- **[X]** marks a fact I measured in this session by reading a published file without running or loading it. Section 12 gives the download link and the SHA-256 of each file, and the method.
- GitHub issues were read through the public GitHub REST API or the issue page, without signing in. Only the comments visible that way were read.
- Vendor pages were first read through a fetch tool that summarises pages. The ntkernel.com, SSL.com and Sectigo pages were then read again as raw page text, and the terms and prices quoted from them are verbatim. DigiCert's page refused a direct fetch, so its figures rest on the summarising fetch alone. Confirm any price or licence term with the vendor before relying on it.
- Nothing here is legal advice. The licence reading in section 4 needs a person's review.

## 1. Short answer

**Finding that changes the question.** The official WinDivert 2.2.x drivers are not merely cross-signed. Each one carries a second signature made by Microsoft through the Hardware Dev Center, and that signature is an *attestation* signature, not a Hardware Lab Kit (HLK) certification [X]. No published WinDivert build is HLK-certified [X]. Microsoft's pages on the Windows Driver Policy say that drivers "signed through the Microsoft WHCP certification process" load, and never say whether an attestation signature counts [M1][M2]. So the day-one question for M0-01 is not only "does it load" but "what blocked it".

**Second finding.** The current drivers of the two realistic alternative backends, WinpkFilter 3.6.2 and Npcap 1.90, and Microsoft's own XDP for Windows 1.4.0, carry the same attestation marking [X]. If the policy rejects attestation signatures as such, it rejects those drivers too **(inference)**. Changing backend does not then avoid the signing problem.

**Recommendation, ranked.**

1. **A newly Microsoft-signed WinDivert build**, from current upstream source. Attestation-signed if M0-01 shows that the policy accepts attestation; HLK-certified if not. Obtain it, in order of preference, from an upstream release, from a signing sponsor such as OSSign, or through the project's own Hardware Dev Center account. This keeps `PacketBackend`, `ProcessSource` and the packet semantics of spec sections 2 to 5 as they are. It changes the driver lifecycle and licensing text, `doctor`, the driver tests and the release steps (section 10). Microsoft says Windows Server loads only HLK-tested drivers [M4], so the spec's Server platforms may need certification in any case (section 9).
2. **WinpkFilter behind `PacketBackend`**, with `ProcessSource` rebuilt on ETW and the IP Helper API. Take it only if nobody can sign a WinDivert build for the project, M0-01 shows that attestation-signed drivers load, *and* the vendor lets the project ship the vendor's own signed driver as it is. A custom build is the customer's to sign [B2], which brings back the account question (fact B). It costs a commercial licence, `socket_block`, filtering in the kernel by the compiled rule filter, and exact process attribution; it probably costs loopback targeting too **(inference)**. Its fail-open behaviour and its terms for an open-source project are unconfirmed (section 8.2).
3. **Our own WFP callout driver.** Take it only if a WinDivert build cannot get through Microsoft's portal or the HLK for a reason specific to WinDivert, and that reason is not a deliberate block (section 8.4). It needs the same account and tests as option 1 and adds months of kernel work. It reverses a stated non-goal.
4. **Not viable now:** XDP for Windows (supported on Windows Server only, layer 2, no loopback or process data), eBPF for Windows (releases are test-signed), Npcap (licence forbids redistribution; probably not an in-path backend, **inference**).
5. **Stopgap, not a backend:** a driverless mode using built-in Windows features (rate limit, block, adapter disconnect). It cannot delay, drop by probability, reorder or corrupt. It is acceptable only if it meets the fail-open rules of spec section 10, which is doubtful (section 5.6) and needs a person's review.

**What decides between them.** Two facts that this research could not settle, and that M0-01 and the owner can:

| Fact | Who can settle it | Effect |
| --- | --- | --- |
| A. What blocks WinDivert 2.2.2-A, and whether a recent attestation-signed driver loads on the same enforcing system | M0-01 (T-DRV-2), see section 2.4 | Chooses attestation (weeks, no test lab) or HLK certification (test lab, months) for option 1, and whether option 2 can work at all. The durations are my estimates (section 4.3) |
| B. Whether the project, a sponsor or upstream can hold a Hardware Dev Center account (organisation, EV certificate, signed agreements) | The owner | Without it, options 1 and 3 are closed. Option 2 remains only if the vendor's own signed driver may be shipped as it is and attestation is accepted; a custom or certified WinpkFilter build is the customer's to sign [B2], so it needs fact B too |

## 2. What the policy accepts

### 2.1 What Microsoft says

- With the April 2026 security update, drivers from the cross-signed program "are no longer trusted by default". Two classes load under enforcement: "Drivers properly signed through the Microsoft WHCP certification process" and "Drivers that appear on the Windows Driver policy allow list of reputable drivers signed by the cross-signed program" [M1].
- The steps Microsoft gives a publisher are: join the Hardware Dev Center "with a valid EV (Extended Validation) code signing certificate", create a submission, "Run the HLK tests", submit the HLK results, then "Microsoft will sign the driver with the WHCP certificate" [M1].
- The announcement says drivers "must be WHCP certified and signed through the Microsoft HDC portal" and that WHCP "requires Hardware Lab Kit (HLK) test results" [M2].
- Scope: Windows 11 24H2, 25H2, 26H1, Windows Server 2025 and all later versions [M2]. Evaluation ends after 250 hours of active use and three restarts (two on Windows Server) with no violation [M1]. The uptime figure was raised from 100 to 250 hours in June 2026 [M2].
- "There is currently no way to bypass the policy for individual drivers" [M1].
- Neither page contains the word "attestation" in its body [M1][M2]. A reader asked on 7 December 2026, in the comments of the announcement, whether attestation-signed drivers load under enforcement, saying "the docs conflict on it". No Microsoft reply was visible (16 of 26 comments could be read) [M2].

### 2.2 Certification and attestation

- Attestation signing "doesn't require HLK testing" and is described as "For testing purposes only". The same page says "An attestation signature from Microsoft indicates that Windows trusts the driver" [M4].
- A second Microsoft page lists it as a production option: "Starting in Windows 10, use either Windows Hardware Compatibility Program (WHCP) or attestation signing" [M6]. A third says "For testing on Windows 10 client only systems, you can submit your drivers for attestation signing" [M7]. These conflict; see section 9.
- "Windows Server 2016 and greater doesn't accept attested device and filter driver signing submissions" and loads only dashboard-signed drivers that pass the HLK tests [M4]. Microsoft Support does not support attestation-signed kernel drivers on Windows Server, with stated exceptions [M9].
- The two kinds can be told apart in the signature. A certified driver's signing certificate has the usage "Windows Hardware Driver Verification", object identifier `1.3.6.1.4.1.311.10.3.5`. An attestation-signed driver also has "Windows Hardware Driver Attested Verification", `1.3.6.1.4.1.311.10.3.5.1` [M8][M9].

### 2.3 What the published drivers carry

Read from the release files, never loaded [X]:

| Driver file (x64) | First signature | Microsoft signature | Attested marking | Microsoft signature timestamp |
| --- | --- | --- | --- | --- |
| WinDivert 2.2.2-A `WinDivert64.sys` | Sponsor EV certificate (Sectigo chain), countersigned 20 September 2022 | Microsoft Windows Hardware Compatibility Publisher, certificate valid 7 June 2022 to 1 June 2023 | Yes | None found |
| WinDivert 2.2.1-A | Same sponsor, countersigned 31 July 2022 | Same publisher | Yes | None found |
| WinDivert 2.2.0-A, -B, -C | Three different sponsors' EV certificates, October 2019 | Same publisher, certificate valid 5 June 2019 to 3 June 2020 | Yes | None found |
| WinpkFilter 3.6.2 (Windows 10 x64 driver) | Vendor EV certificate | Same publisher | Yes | 17 May 2025 |
| Npcap 1.90 `npcap.sys` | Vendor EV certificate | Same publisher | Yes | 20 October 2026 |
| XDP for Windows 1.4.0 `xdp.sys` | None (Microsoft only) | Same publisher; also carries `1.3.6.1.4.1.311.10.3.39` | Yes | 29 July 2026 |
| eBPF for Windows 1.8.0 `eBPFCore.sys`, `NetEbpfExt.sys` | A WDK test certificate | None | Not applicable | Not applicable |

Consequences:

- Issue 414's wording, that Windows "appears to reject its legacy cross-signing", is the reporter's guess [W1]. The file has a Microsoft attestation signature [X]. The sponsor signatures on 2.2.1 and 2.2.2 date from 2022, after the cross-certificates expired in July 2021 [M6], which suggests that those builds have relied on the Microsoft signature all along **(inference; I found no Microsoft statement of how Windows evaluates such a file)**.
- A new attestation submission of the same WinDivert source would produce the same kind of signature that 2.2.2-A already has **(inference)**. It helps only if the block is tied to something particular to the 2022 file.
- One thing is particular to the WinDivert files: my reader found no timestamp on their Microsoft signature, and the signing certificate expired in 2023. The same reader found timestamps on the other three vendors' Microsoft signatures, nested ones included [X]. Whether Windows gives this any weight is unknown. The maintainer's view that an expired certificate does not matter because the signature is timestamped [W5] fits the sponsor signature, which has a timestamp [X]; it does not settle the Microsoft one **(inference)**.

### 2.4 Why WinDivert is blocked: three explanations and how to tell them apart

Field reports:

- Issue 414: Windows 11 build 26300, WinDivert 2.2.2 variant A, error 1275 [W1]. Error 1275 is `ERROR_DRIVER_BLOCKED`, "This driver has been blocked from loading" [M22].
- A second, detailed report on build 26300.9457 (the reporter calls it 26H2): `sc.exe start WinDivert` fails with 1275; the file is 94,144 bytes, version 2.2, with a valid Authenticode signature; turning off Memory Integrity, Smart App Control, the vulnerable driver blocklist, driver signature enforcement and Secure Boot changed nothing; **no event 3077 was found** in the Code Integrity log; `CiTool` listed the policy `8f9cb695-…` as enforced under the name "Microsoft Windows Cross Certificates for Code Integrity Exceptions Policy"; the reporter states there is "no confirmation that it is this policy that blocks WinDivert" [F1].
- Drivers that are blocked by the Windows Driver Policy elsewhere show different symptoms: WinBtrfs logs events 3076 and 3077 with the policy identifiers [F2], and in a report that its author ties to this policy, another driver fails with the text "Application Control policy has blocked this file" [F3].
- Both reports are on build 26300 [W1][F1]. I found no report of the block on Windows 11 24H2 or 25H2, and no report of Npcap or WinpkFilter being blocked, in the trackers searched [F4]. Absence of reports is weak evidence, and if those drivers do load, the reason could be an entry on the allow list and not acceptance of attestation **(inference)**.
- On the same build as the second report, 26300.9457, a block by the Windows Driver Policy does leave events: a WinBtrfs user found 3076 with the audit policy identifier and 3077 with `{8F9CB695-5D48-48D6-A329-7202B44607E3}` for `btrfs.sys` [F2]. The WinDivert report found no 3077 on that build [F1]. This is the best evidence for explanation H3 below, and it is one person's log search, not a controlled test.
- WinDivert does not appear in Microsoft's published vulnerable driver blocklist: no match for "divert", "reqrypt" or "basil" [M18][X]. Hash rules cannot be ruled out this way.

Explanations, all **(inference)**:

| | Explanation | What M0-01 would see |
| --- | --- | --- |
| H1 | The policy accepts only HLK-certified drivers; every attestation-signed driver is blocked | Event 3077 naming `WinDivert64.sys` and policy `{8F9CB695-5D48-48D6-A329-7202B44607E3}`; a recent attestation-signed control driver is blocked as well; in evaluation mode both load and log 3076 |
| H2 | The policy accepts attestation, but not this 2022 signature (expired signer, no timestamp) | Event 3077 naming `WinDivert64.sys` and the same policy; a control driver that is not on the allow list loads |
| H3 | Something other than the Windows Driver Policy blocks this driver on 26300-series builds, keyed on its hash, name or version | 1275 with no 3076 or 3077; the failure also happens in evaluation mode, where the policy only audits; the control driver loads |

Two results fit none of these, and both go to the deliberate-block check below before anything else. One is an event 3077 that names a policy other than the Windows Driver Policy. The other is error 1275 under enforcement with no event, while the same file loads in evaluation mode. The report [F1] would look like the second if its machine had loaded the driver before enforcement began, which the report does not say **(inference)**.

Suggested additions to T-DRV-2, for the owner to accept or reject: record the Code Integrity events and their policy identifier at the moment of the failed load; repeat the load in evaluation mode, on a freshly made VM or its clean checkpoint and never by switching an enforcing machine back; run on Windows 11 24H2 or 25H2 and on a 26300-series build; and load one recent attestation-signed driver as a control. Npcap 1.90 fits as a control inside one VM under its free licence, which covers up to five systems [B5]. These run in the VM only (AGENTS.md). None of them needs the policy to be removed or edited, which AGENTS.md forbids on every machine.

**A control that loads is not proof that attestation is accepted.** The policy carries an allow list of "specific drivers and publishers" [M1], and the control could be on it. H2 follows only if it is not. M0-01 can narrow this without changing anything:

- Read the policy, which AGENTS.md allows. Microsoft names the folders that hold the policy file: `%windir%\System32\CodeIntegrity\CiPolicies\Active\` and `EFI\Microsoft\Boot\CiPolicies\Active\` on the EFI partition [M1]. One report found the enforcing policy only on the EFI partition [F2]. Copy the file inside the VM and search it for the control's publisher name and for the names on WinDivert's sponsor certificates. I did not verify that the file's format shows names in readable form, and I found no Microsoft tool for turning it back into readable rules.
- Use two controls from unrelated publishers. Npcap and the free WinpkFilter installer, whose free tier covers "non-profit evaluation", are candidates [B5][B2]. Two publishers on the list are less likely than one **(inference)**. The stock WinpkFilter driver should be one of the controls in any case, because its result also decides whether option 2 is open (section 8.1, row 4).
- The conclusive test is a newly attestation-signed driver from a publisher that cannot be on the list, which means the project's own first build (section 8.1, row 5).

**If H3 holds, or the result fits none of the three, find out whether the block is deliberate before anything else.** If Microsoft or a security product blocks WinDivert on purpose, the project must not rebuild or rename the driver to get past it. Spec sections 10 and 14 say the tool never tries to evade detection, and AGENTS.md forbids hiding the tool from security products. The route is then Microsoft or upstream. If the block is a compatibility block for the load-time crash of issue 408 [W4], a fixed build is the intended remedy **(inference; no source says that such a block exists)**. This judgement is for a person. The same condition holds for every option in this document (section 8.4). The Windows Driver Policy is a different case: Microsoft documents a WHCP signature as its remedy [M1], so option 1 complies with that policy and does not go around it. I found no documented remedy of that kind for a block by a blocklist entry, another Code Integrity policy, a security product or a compatibility rule.

## 3. Upstream WinDivert (task item 1)

- **Issue 414** is open, created 2 December 2026, with no comments and no maintainer reply. Issue 413 is its duplicate, closed in the same minute [W1].
- **Releases.** The latest is still v2.2.2 of 21 September 2022, with one asset, variant A. v2.2.1 (3 August 2022) has variant A only. v2.2.0 (22 October 2019) has variants A, B and C, which "are equivalent modulo the driver signature" [W2]. So "each official variant" in T-DRV-2 means one file for 2.2.2 and 2.2.1, and three for 2.2.0.
- **Activity.** The repository is not archived. The maintainer committed on 21 and 24 November 2026 ("Fix #408"), the first commits since April 2022 [W2].
- **Maintainer statements.**
  - September 2025: the project is "still officially active" and "feature-complete and stable"; the current version "is the long-term supported version"; he is "reluctant to make changes unless for security issues. However, even then it would be difficult, due to the driver signing process (I would need to track down someone willing to do so)" [W3].
  - 20 November 2026, on a crash at driver load (bug check 0xD1): "I will work on a fix. However, getting the driver signed may be an issue." [W4]
  - November 2026: agrees that the expired sponsor certificate is not a problem because the signature is timestamped [W5].
  - 2020: "old WinDivert drivers should continue to work forever" [W6]. The 2026 reports contradict this.
- **How releases get signed.** Sponsors sign with their own EV certificates and Microsoft accounts [W7][W10]. The project page says "Commercial users of WinDivert ought to sign the driver with their own certificate, if possible." [W10]
- **A sponsor's attempt failed.** VPNHood offered EV signing in November 2025 and reported in August 2026 that it gave up: "significant bureaucracy around the driver-signing requirements… our EV certificate eventually expired before we could complete the process" [W3].
- **HLK.** In 2020 a user ran the HLK on WinDivert. Two tests failed and were fixed "by simply installing a provider in DriverEntry… All tests have passed". The change was never merged [W8]. An HLK-certified WinDivert therefore needs a small source change **(inference)**.
- **Portal risk.** In 2020 a Hardware Dev Center scan of WinDivert 1.4.3 returned `"errorInfo":"ConfirmedMalware"`, while a sponsor signed 2.2.0 without trouble [W7].
- **ARM64.** No signed ARM64 build exists [W9].
- **Certification status.** No published build is HLK-certified; all are attestation-signed [X].
- **Other projects.** I found no WinDivert consumer that ships an HLK-certified WinDivert build [F4].

## 4. Signing a WinDivert build ourselves (task item 2)

### 4.1 What a submission needs

- A Hardware Dev Center (Partner Center) account. Registration needs an EV code-signing certificate, the global administrator of the organisation's Microsoft Entra ID tenant, a "legal contact who has the authority to sign agreements on behalf of your organization", company details, and acceptance of several agreements [M10]. The EV certificate proves identity; "You don't need to sign your driver with it" [M10].
- The EV certificate must come from a listed authority (Certum, DigiCert, GlobalSign, IdenTrust, Sectigo, SSL.com) and must be valid at submission [M11]. Azure Trusted Signing cannot stand in for it, according to a Microsoft moderator's answer of April 2026 [M12].
- **Attestation:** a signed CAB holding the driver, its INF and its symbols; no HLK run [M5][M4].
- **HLK certification:** a test lab. The HLK controller runs on Windows Server. "To test systems and filter drivers, you need at least 1 test server and 1 test system." "Test systems are not supported in a virtual PC or any third-party Hypervisor environment." Secure Boot is off on the test client [M13]. That client is a physical machine with Secure Boot turned off, so it must be a separate machine that a person sets up and runs for this purpose. It is never the development host or the project's test VM, and agents do not touch it (AGENTS.md).
- **WFP callout drivers in the HLK:** the test computer must support sleep states S1 to S3 and S4 and must not be domain-joined; there are three test suites; one requirement applies "only if doing packet injection" [M14]. The tests that apply to software and filter drivers rose from 22 to 41 in the 26H1 HLK, with "No new certification bar" [M15]. One vendor reported a WFP callout driver that passed the HLK on 24H2 and failed on 25H2, with no cause given [M16].
- "every time a Production level driver package is rebuilt, Microsoft must sign the package" [M6].
- Not read: the WHCP requirement documents for each Windows version [M17], and the text of the Microsoft agreements.

### 4.2 Cost

Prices as displayed on 13 December 2026:

| Item | Price | Source |
| --- | --- | --- |
| EV code-signing certificate, SSL.com | "$349.00/yr" for one year, down to "$149.00/yr" for five years; two-business-day validation "+$599.00". A YubiKey is listed at "+ $379.00", but the page says that for EV code signing, "particularly for kernel-mode driver signing (Microsoft HLK), a YubiKey may not meet those requirements", so the cost of a suitable key device is not known | [C1], verbatim |
| Code-signing certificate, DigiCert | "$44 / month" (subscription $696.00) and "$62 / month" (subscription $972.00); the page did not make clear which is EV | [C2], through a summarising fetch only |
| Code-signing certificate, Sectigo | "starts at $536.25 per year when customers choose the five-year option. The cost goes up for shorter time periods and for EV code signing certificates" | [C3], verbatim |
| EV certificate, as quoted by developers in forum posts | "$300/year" and "$400 a year" | [M12][F2] |
| Hardware Dev Center registration, and each submission | No fee is stated on the pages read. Not verified | [M10][M5] |
| HLK test lab (Windows Server for the controller, one physical test PC) | No price found | |
| OSSign | "Free code signing for qualifying open source projects" | [C4] |

### 4.3 Elapsed time

- Certificate validation: "3–5 day validation" [C1].
- Microsoft's turnaround for registration and for a submission: no figure found.
- The full HLK test list for a product type "can take days or even weeks to complete" [M9].
- The one documented attempt by a company to sign WinDivert lasted about ten months and failed [W3].
- My estimate **(inference)**: three to eight weeks for a first attestation-signed build, most of it registration; two to four months for a first HLK-certified build, including the lab and the provider change. Later builds are faster.

### 4.4 Who can hold the account

- The registration pages speak of an organisation throughout [M10]. Whether an individual, or a project with no legal entity, can register is not stated in the pages read (open question 4).
- SSL.com sells a "Sole Proprietor EV" certificate "for sole proprietors and individual developers without a registered business entity" [C1]. Whether the Hardware Dev Center accepts it is not verified.
- The WinBtrfs maintainer says "there's no route for a hobbyist open-source project to get an EV certificate" [F2]. This conflicts with the line above and with OSSign's offer.
- OSSign states: "The company that sponsors the project is a Microsoft Hardware Developer Program member, which does allow us to sign kernel-level drivers. Primarily, we can offer attestation signing but under some circumstances we can also offer WHQL certification and signing if it is strictly necessary for the project." [C4] Eligibility, terms and waiting time were not found.

### 4.5 What the LGPL requires of a re-signed build

WinDivert is "dual-licensed under your choice of the GNU Lesser General Public License (LGPL) Version 3 or the GNU General Public License (GPL) Version 2" [W11]. The spec takes the LGPLv3 option (section 3).

- **Unmodified source, new signature.** Ship the licence texts and a notice that the library is used, and offer the source that corresponds to the exact binaries, including "scripts to control" the build [L1][L2]. This matches what the spec already plans, except that the source must now match *our* build, not upstream's archive.
- **Modified source** (the provider change for the HLK, a renamed driver, or fixes taken from the master branch after 2.2.2). The work is a modified version: it must "carry prominent notices stating that you modified it, and giving a relevant date" and stay under the LGPL [L1][L2].
- **Replaceable library.** The LGPL asks that the application work "with a modified version of the Library that is interface-compatible" [L1]. The spec's switch that turns the hash pin off serves this.
- **Signing keys.** Installation information is owed only when the work is conveyed in or for a "User Product" [L2]. My reading is that a downloaded PC utility is not that case, so no signing key is owed **(inference; needs legal review)**. Microsoft's page answers "Yes" to "Is Microsoft the sole provider of production kernel-mode code signatures?" and says that a rebuilt production driver package must be signed by Microsoft again [M6]. A user who rebuilds the driver therefore cannot load it without a Microsoft signature of their own, on a system with Secure Boot on and the policy enforcing **(inference from [M6]; test-signing modes and other configurations were not sourced)**. Say so in the documentation.
- **Driver name: a decision for the owner (inference).** Keeping upstream's driver and service name keeps one driver shared with other WinDivert tools, so the Reflect listing, the handle priorities and the uninstall check work as the spec describes. A separate name isolates the project's build from other tools' copies, but breaks those three things, and both `WinDivert.dll` and the driver are then modified versions. A new name must never be used to get past a deliberate block (section 2.4). Whichever is chosen, the file metadata, `doctor` and the documentation must say plainly that the driver is WinDivert.
- **Detection by security products (inference).** Spec section 10 says that antivirus, EDR and anti-cheat products may flag WinDivert and that the tool never tries to evade detection; section 14 names anti-cheat as a risk. Any newly built driver has a new file hash, as an upstream release would. A new driver name goes further: it takes the driver out of detections keyed on the name WinDivert, whatever the motive for the change. That is a reason to keep upstream's name unless a person decides otherwise with spec section 10 in view (open question 18).

### 4.6 Who maintains it

- Upstream has one maintainer, treats 2.2.x as finished, and depends on volunteers for signing [W3].
- If the project signs, the owner holds the account, keeps the EV certificate valid, and repeats the submission for every rebuild [M6]. Whether a certified driver must be tested again for each new Windows version is not stated in the pages read (open question 11). This is a new standing duty for a person; agents cannot do it.

## 5. Other capture backends (task item 3)

The first test for a `PacketBackend` is whether it can take a packet out of the path, hold it, and put it back later, changed or not. `ProcessSource` is scored separately, because spec section 5 needs socket and flow events.

### 5.1 WinpkFilter (Windows Packet Filter, NT Kernel Resources)

- **What it is.** An NDIS 6 lightweight filter driver with a user-mode library [B2]. "Inspect, modify, drop, and inject raw network packets at the NDIS layer"; packets can be injected toward the adapter or toward the stack [B1]. It passes the first test.
- **Signature.** Vendor EV plus Microsoft attestation [X]. Same uncertainty as WinDivert under explanation H1.
- **Licence.** The library is MIT. "The WinpkFilter driver has separate licensing terms" [B1]. The tiers, verbatim from the licensing page [B2]:
  - Personal / Academic, "$0": "Official signed driver installer"; no "Commercial redistribution rights"; no "Custom driver build / isolation".
  - Developer License, "$3,000 USD • One-time perpetual": "Royalty-free redistribution with commercial software", "1 custom driver build included (unique name/GUIDs)", "Pre-compiled signed drivers (x64, ARM64, x86)". A year's renewal of updates and support is "$2,000 USD".
  - Source Code License, "$9,000".
- **Who signs.** "Custom driver builds are supplied for customer deployment and signing. Code-signing, Microsoft Attestation signing, WHQL/HLK certification, and production signing credentials are the customer's responsibility. NT KERNEL can assist with driver-package preparation and the Microsoft signing workflow where practical, but signing or certification is not included or guaranteed as part of the license." [B2]
  - So a licensee receives the vendor's pre-compiled signed drivers, and a custom build that the licensee must get signed.
  - The page does not say whether a licensee may redistribute the pre-compiled signed driver as it is. If it may, option 2 needs no signing by us for as long as attestation is accepted. If a custom build is required, or wanted, option 2 needs the project's own Hardware Dev Center account, as option 1 does **(inference)**.
  - HLK certification is the customer's in every case. Under explanation H1, option 2 therefore needs our own account and an HLK run **(inference)**.
  - The vendor's reason for custom builds is that the default service name is shared: relying on it "can lead to conflicts if the end-user installs another application that also utilizes Windows Packet Filter" [B2].
- **Open source.** The page speaks of commercial software only. It does not say whether an MIT OR Apache-2.0 project may bundle the driver, under which tier, or whether the free tier allows non-commercial redistribution [B2]. Ask the vendor (open question 7). Asking users to install the vendor's free signed installer themselves would avoid redistribution, but the free tier is for "personal research, students, academic instruction, and non-profit evaluation" [B2], which does not fit every user **(inference)**.
- **Loopback.** Not documented in the pages read. A filter on network adapters probably does not see loopback traffic **(inference)**.
- **IPv6 and forwarded traffic.** The repository has an example that parses IPv6 headers and one that shares an Internet connection by address translation [B1], so both kinds of traffic reach the library. How well they are handled was not tested.
- **Process attribution.** None in the driver. The project's own example attributes "outbound UDP datagrams and TCP SYNs to processes with ETW events" and compares that with the IP Helper API [B1]. This is less exact than WinDivert's SOCKET and FLOW layers **(inference)**.
- **Other.** x64, x86 and ARM64 [B2]. Latest release 3.6.2, 23 October 2025 [B1]. One of its examples, `lfnemu`, emulates a long fat network, which is close to this project's use [B1].

### 5.2 XDP for Windows (Microsoft)

- MIT. AF_XDP sockets "receive/inspect/drop/send network traffic via XDP hook points" at layer 2, on receive and transmit [B3].
- "currently tested and officially supported on Windows Server 2022 and 2025"; x64; "no plan to ship XDP as a part of Windows" [B3]. The spec's platforms are Windows 10, Windows 11 and Windows Server 2019 and later (spec section 1), so XDP would cover only part of the Server range.
- Signed by Microsoft alone, with the attested marking as well [X].
- No loopback and no process information in the documents read [B3].
- Verdict: not viable now. Worth another look if Microsoft supports client Windows.

### 5.3 eBPF for Windows (Microsoft)

- MIT. Release 1.8.0 is marked prerelease, and its drivers are signed with a WDK test certificate, with no Microsoft signature [X][B4]. I did not look for a production-signed build.
- Under HVCI, programs run in native mode, which "entails compiling eBPF programs into regular Windows drivers" [B4]. Each such driver would need signing.
- Verdict: not viable.

### 5.4 Npcap

- "not open source software and may not be redistributed or used in other software without special permission"; the free version is "usually limited to installation on five systems"; redistribution needs the commercial OEM licence [B5].
- It captures copies and sends new packets; it does not hold the original packet in the path **(inference; not checked against the Npcap documentation)**. It fails the first test.
- Verdict: rejected.

### 5.5 Not evaluated in depth

- **Portmaster and Fort Firewall** each ship their own kernel driver under GPL-3.0 [B6]. They are firewalls, not general diversion libraries **(inference)**. Not read further.
- **Wintun** and other virtual-adapter drivers see only traffic routed to them **(inference)**. Not read.
- **An external impairment node** (a Linux router or VM running `netem`) needs no Windows driver but loses process targeting and loopback **(inference)**. Not researched.

### 5.6 Driverless stopgap

- `New-NetQosPolicy` can throttle traffic matched by application path, protocol, ports and address prefixes with `-ThrottleRateActionBitsPerSecond`. It has no parameter for delay, loss or jitter [M21].
- Windows Firewall or user-mode WFP filters can block traffic by application or address **(inference; not sourced)**.
- Adapter disconnect already acts outside WinDivert (spec section 4).
- This covers `rate`, `blackhole`, `outage` and adapter actions only. It is a degraded mode to keep the tool useful on a blocked system, not a `PacketBackend`.
- **Fail-open risk.** Spec section 10 requires that impairment stops when the service dies, that no rule survives a restart, and that the protected ports stay reachable. A QoS policy is system configuration, not tied to the process that made it **(inference)**; even in the `ActiveStore` it is documented only as not persisting after a restart [M21]. A firewall rule also outlives the process that made it **(inference)**. A stopgap is acceptable only if every setting it makes disappears with the service process (for example filters added in a dynamic WFP session; **inference, not sourced**), exempts the protected ports, and passes T-SAFE-1, T-SAFE-2 and T-SAFE-3. `New-NetQosPolicy` as documented does not meet the first condition, so the stopgap may have no rate limit at all. A person must review this before any work starts.

## 6. Our own WFP callout driver (task item 4)

- **Feasibility.** WFP gives a callout driver what WinDivert uses: functions to inject "pended or modified packet data" into the send, receive and forwarding paths at the network layer [M19]. Injected packets are indicated to the callout again, so it must recognise its own with `FwpsQueryPacketInjectionState0`; checksums must be fixed after changes [M19].
- **Process data.** Only the ALE layers supply a process identifier and path (resource assignment, listen, connect, receive-accept, flow established, endpoint closure). The IP packet and forwarding layers supply none [M20]. An own driver would have the same split between packet and process data that the spec describes for WinDivert.
- **Scope (inference).** Callouts at the inbound and outbound IP packet layers and the forward layer for IPv4 and IPv6, with queueing and reinjection; ALE callouts for flow and socket events and for `socket_block`; a filter evaluated in the kernel, or a coarse kernel filter with full matching in user mode; a batched, overlapped device interface; timestamps; loopback handling; an access-control list; diversion that stops when the handle closes; clean unload.
- **Signing path.** The same as section 4: account, EV certificate, attestation or HLK [M10][M4][M14]. Nothing is saved.
- **Effort (inference).** Several person-months to a driver that passes the HLK and Driver Verifier, then permanent maintenance of kernel code. WinDivert, after years in service, had a load-time crash found in 2026 [W4]. `windows-drivers-rs` was not evaluated; assume C and the WDK.
- **Gains (inference).** The driver could be MIT OR Apache-2.0, which removes the LGPL questions, and its interface could fit the engine exactly.
- **Cost to the spec.** "A custom kernel driver" is a non-goal and "No kernel code to write or sign" is a stated reason for choosing WinDivert (spec section 1).

## 7. Comparison

A cell with no source key is my inference.

| | WinDivert 2.2.2-A as published | WinDivert, newly signed | WinpkFilter | Own WFP driver | XDP for Windows | Npcap | eBPF for Windows |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Microsoft signature today | Attestation, 2022 [X] | None yet | Attestation, 2025 [X] | None | Microsoft, attested marking, 2026 [X] | Attestation, 2026 [X] | Test-signed [X] |
| Loads under enforcement | Reported blocked on build 26300 [W1][F1] | Unknown until fact A | Unknown until fact A; no block reports found [F4] | As signed | Unknown until fact A | Unknown until fact A; no block reports found [F4] | Not Microsoft-signed [X] |
| Needs a newly signed build (ours, a sponsor's or the vendor's) | No | Yes | No, if the vendor's own signed driver may be shipped as it is and H1 is false. Yes for a custom build, and for HLK certification under H1: both are "the customer's responsibility" [B2] | Yes | No | No | Yes |
| Licence | LGPLv3 or GPLv2 [W11] | Same, plus modified-version duties if patched | Proprietary driver; $3,000 to redistribute; open-source terms unknown [B2] | Ours | MIT [B3] | Proprietary; no redistribution [B5] | MIT [B4] |
| Hold and reinject | Yes (spec 3) | Yes | Yes [B1] | Yes [M19] | Yes, layer 2 [B3] | No **(inference)** | Not assessed |
| Loopback | Yes [W10] | Yes | Probably not **(inference)** | Yes, with work **(inference)** | Not documented [B3] | Not assessed | Not assessed |
| IPv6 | Yes [W10] | Yes | Yes, by its examples [B1] | Yes [M20] | Frames [B3] | Not assessed | Not assessed |
| Forwarded traffic | Yes (spec 3) | Yes | Yes, by its examples [B1] | Yes [M19] | Frames [B3] | Not assessed | Not assessed |
| Process attribution | SOCKET and FLOW layers (spec 3) | Same | None in driver; ETW and IP Helper [B1] | ALE layers [M20] | None [B3] | Not assessed | Not assessed |
| `socket_block` | Yes (spec 4) | Yes | No | Yes, with work **(inference)** | No | No | Not assessed |
| Supported Windows | Client; Server in doubt, [M4] against [W7] | Attestation: client only per [M4]; HLK: client and Server | Versions not stated in the pages read; x64, x86 and ARM64 builds [B2] | As tested | Server 2022, 2025 [B3] | Not assessed | Prerelease [B4] |
| Work for this project | None | Signing, a build pipeline, licence duties, changes to `doctor` and the driver tests | New backend and new `ProcessSource`; signing too if a custom build is needed [B2] | New driver plus signing | Not viable | Rejected | Not viable |
| Who maintains the driver | Upstream, one person [W3] | Upstream source; we sign each build | Vendor | We do | Microsoft | Vendor | Microsoft |

## 8. Ranked recommendation

### 8.1 Decision on the day M0-01 reports

The control driver is my suggestion (section 2.4); the M0-01 task does not include one. The table therefore also covers results with no control.

In this table an event "names the Windows Driver Policy" when its policy identifier is `{8F9CB695-5D48-48D6-A329-7202B44607E3}` for event 3077, or the audit policy `{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}` for event 3076 [M1]. Rows 3 to 5 apply only then. That policy has a documented remedy, a WHCP signature [M1], so option 1 complies with it. Every other kind of block goes to the deliberate-block check first (rows 6 to 9). Until that check is done there is no new build, no use of an older variant and no change of backend.

| M0-01 result | Decision |
| --- | --- |
| 1. 2.2.2-A loads under enforcement on every build tested, a 26300-series build among them | No fallback. Still ask upstream for a signed release with the fix for issue 408 |
| 2. 2.2.2-A loads under enforcement on Windows 11 24H2 or 25H2, and is blocked on a 26300-series build | Build on WinDivert as shipped for the versions where it loads, and have `doctor` report the block elsewhere. Whether the first release must support 26300-series builds is a question for the owner (open question 21): the spec names "Windows 10 and 11" with no version, and nothing I read says whether build 26300 is a released version; reporters call it 26H2 [F1][F2]. Classify the block on the 26300-series build by rows 3 to 9. If it is the Windows Driver Policy, start option 1 in parallel at the signing level those rows give, because later Windows versions will probably behave like that build **(inference)** |
| 3. Blocked with an event 3077 that names the Windows Driver Policy; a control driver loads and is shown not to be on the allow list (H2) | Option 1 with **attestation** signing. Weeks, no test lab (my estimate) |
| 4. Blocked with an event 3077 that names the Windows Driver Policy; the control driver is blocked in the same way (H1) | Option 1 with **HLK certification** (months; my estimate). Under H1 the stock WinpkFilter driver would be blocked as well, because it carries the same attestation marking [X] **(inference; untested)**. Run it as one of the controls before closing option 2 (section 2.4). If it loads all the same, that may be through an allow-list entry, which can be withdrawn **(inference)**; and the vendor leaves HLK certification to the customer [B2]. If nobody can get a build certified, there is no certified driver for affected systems: say so in the documentation, and consider the driverless stopgap only if it meets the conditions of section 5.6 |
| 5. Blocked with an event 3077 that names the Windows Driver Policy; no control was run, or the control loads but may be on the allow list | H1 and H2 are not separated. Take option 1 and do first what both signing levels share: fact B, the account, a reproducible build. Then let the first attestation-signed build be the test, loaded on the enforcing VM: if it loads, stop there; if it is blocked, go on to HLK certification. Attestation uses the same account and needs no lab [M4][M5], so this order costs little **(inference)** |
| 6. Blocked with an event 3077, or audited with an event 3076, that names any other policy | A rule in another Code Integrity policy blocks this file: Microsoft's vulnerable driver blocklist, or an App Control policy that an organisation set **(inference: I did not source how such blocks are logged)**. That is a deliberate block. A newly signed build has a new hash and would get past a hash rule, which makes it a workaround, so option 1 is closed here, and so are the other options (8.4). Take it to Microsoft or upstream, or to the machine's administrator for a local policy. A person decides what follows |
| 7. Blocked with 1275 and no Code Integrity event, also in evaluation mode (H3) | Find what the block is keyed on and whether it is deliberate (section 2.4). If it is deliberate, no option here is a way around it (8.4): go to Microsoft or upstream, and a person decides what follows. If it is tied to the issue 408 crash, a fixed, newly signed build (option 1) is the likely remedy **(inference)**. Option 2 comes into play on the same condition only, and it avoids signing by us only with the vendor's own signed driver (8.2) |
| 8. Blocked with 1275 under enforcement and no event 3076 or 3077, while the same file loads in evaluation mode, with or without a 3076 | This fits none of H1 to H3: the block follows enforcement but leaves no policy event. The field report [F1] shows the enforcing half of this pattern. Do the deliberate-block check first (section 2.4): find which component refuses the load and what the refusal is keyed on, from the logs alone. Do not assume that the Windows Driver Policy blocked it without logging; if something else did, a new build would be a workaround. If the logs do not answer, ask Microsoft or upstream. Row 5 applies only once the check shows that the Windows Driver Policy is the cause. A person decides |
| 9. An older variant (2.2.0-A, -B or -C) loads under enforcement and 2.2.2-A does not | This speaks against H1, since the 2.2.0 files are attestation-signed too [X]. A block that hits 2.2.2-A and spares 2.2.0 is also what a rule on one file's hash or version looks like **(inference)**, and such a rule may be deliberate. So classify the 2.2.2-A block by rows 3 to 8 first, and do the checks of section 2.4: what the block is keyed on, and whether it is deliberate. Until then there is no new build and no use of 2.2.0, not even for development, because running an older variant to get past a block on the newer one is itself a workaround. If the block proves to be the Windows Driver Policy (rows 3 to 5), then 2.2.0 probably loads through the allow list: its sponsor signature dates from 2019, before the cross-certificates expired [M6], and the list covers publishers of the cross-signed program [M1] **(inference)**. Even then, do not release on 2.2.0. It is the October 2019 build [W2]; it lacks whatever 2.2.1 and 2.2.2 changed (I did not analyse the release notes) and the fix for issue 408 [W4]; and an allow-list entry can be withdrawn **(inference)**. Start option 1 as in row 5. 2.2.0 may then serve development in the VM, if the owner accepts that |
| 10. No enforcing system was available; evaluation mode only | Fact A stays open, and M0-01 must say exactly what is missing. Evaluation mode still separates some cases **(inference from [M1] and from [F2], where a driver that enforcement blocked also logged 3076 under the audit policy)**. If 2.2.2-A fails with 1275 here too, treat it as row 7. If it logs a 3076 that names another policy, treat it as row 6. If it loads and logs a 3076 that names the Windows Driver Policy's audit policy, expect a block under enforcement and follow row 5 as far as it goes without an enforcing system: do the shared steps, then load the project's first attestation-signed build in evaluation mode. No 3076 for that build, while 2.2.2-A still logs one, is provisional evidence that the new signature is accepted; a 3076 for it points to HLK certification. A control that also logs 3076 points to H1 (row 4), and one that logs none points to H2, subject to the allow-list caveat. If 2.2.2-A loads and logs no 3076, the policy has no objection on that build, and the project can go provisionally. Every one of these readings is provisional **(inference)**: row 8 describes a file that loads in evaluation mode and is still refused under enforcement, and the report [F1] may be such a case. Confirm on an enforcing system before M1 closes and before any release depends on it. In every case start what all routes need: settle fact B, ask upstream, ask OSSign and the WinpkFilter vendor, and keep WinDivert types out of the frozen interfaces (8.4) |

### 8.2 The order, and why

1. **Newly signed WinDivert build.**
   - It changes no interface and no packet behaviour the spec depends on, provided the build comes from the same source as 2.2.2 or the differences are re-tested. Section 10 lists what does change.
   - Route a: upstream. The maintainer is active again and is working on issue 408, but says signing "may be an issue" [W4]. A person should ask on issues 414 and 408 what is planned and offer help. Do not wait on it alone.
   - Route b: a sponsor. OSSign offers attestation and, where strictly necessary, certification [C4].
   - Route c: the project's own account (section 4).
   - Build from a pinned upstream commit, decide the driver name, and publish the source and the notices (section 4.5).
   - A build whose driver source differs from 2.2.2, through the provider change for the HLK [W8], the fix for issue 408 [W4] or a new driver name, must show again that diversion stops when the handle closes, and must pass T-SAFE-1, T-SAFE-2 and T-SAFE-3 as well as T-DRV-1 and T-DRV-2, before it is released.
2. **WinpkFilter.** The only complete in-path alternative whose vendor already ships a Microsoft-signed driver for client Windows. It needs no signing by us only if the vendor's own signed driver may be redistributed as it is and H1 is false. A custom build, and HLK certification under H1, are the customer's to obtain [B2], and option 2 then depends on fact B as option 1 does. It loses features (section 5.1) and adds a proprietary dependency whose open-source terms are unknown. Three conditions come before choosing it: the vendor permits bundling (open question 7); a test shows that traffic flows again when the controlling process dies, as spec section 10 requires (open question 14); and loopback is confirmed, or its loss is accepted. Until then it is a candidate, not a decision. Where it does need our signing, it still ranks above option 3 on effort, because the driver exists, but it then has no advantage over option 1 except where WinDivert itself is the obstacle **(inference)**.
3. **Own WFP callout driver.** Same gate as option 1, far more work. Choose it over option 1 only if WinDivert itself is the obstacle for a reason that is not a deliberate block: an HLK failure that cannot be fixed, or licence terms that cannot be met. A malware verdict in the portal [W7] is first a matter to raise with Microsoft; if Microsoft upholds it on purpose, it is a deliberate block, and a driver of our own is then no answer (8.4). Its design must meet the fail-open rule too: diversion ends when the handle closes.
4. **XDP, eBPF, Npcap.** Not viable (sections 5.2 to 5.4).

### 8.3 What would change the order

- If WinpkFilter's vendor permits an open-source project to bundle the vendor's own signed driver at no cost, and H2 or a non-deliberate H3 holds, option 2 becomes a possible interim release while option 1 is arranged.
- If neither upstream, a sponsor nor the project can get a build signed, options 1 and 3 fall away. Option 2 then leads only if H1 is false, the vendor's own signed driver may be shipped as it is, and its conditions in 8.2 are met. Otherwise there is no driver route, because a custom or certified WinpkFilter build needs the same account [B2].
- If Microsoft states that attestation signatures are accepted, H1 is closed without a test.
- If Microsoft supports XDP on client Windows, re-evaluate it.

### 8.4 Advice that holds whatever is chosen

- Keep WinDivert types (address structure, layers, filter text) out of the `PacketBackend` and `ProcessSource` signatures when they are frozen in M1. Otherwise option 2 or 3 costs an interface break later **(inference)**.
- Do not tell users to remove the policy. The spec already says this. Field reports also say the documented removal command fails with access denied on 26300-series builds [F1][F2].
- **A deliberate block is not to be worked around, by any option.** If Microsoft or a security product blocks WinDivert on purpose, then a rebuilt or renamed WinDivert, WinpkFilter and a driver of our own are all ways around that block when they are chosen to get past it. Spec section 10 ("The tool never tries to evade detection") and AGENTS.md rule this out. Whether another backend is still legitimate depends on what the block is aimed at: a defect in one driver, or packet diversion as such **(inference)**. A person decides (open question 17). The Windows Driver Policy is the one block with a documented remedy, a WHCP signature [M1], and option 1 is that remedy. Rows 6 to 9 of section 8.1 send every other kind of block to this check before any build.
- **Custom kernel signers are ruled out.** The route in [M3] means adding a signed App Control policy to the machine. AGENTS.md forbids adding or editing a Code Integrity policy on any machine, and spec section 14 says the tool's documentation does not recommend changing the policy.

## 9. Where sources conflict

| Topic | One source | Another source |
| --- | --- | --- |
| Is attestation a production route | "For testing purposes only" [M4]; "For testing on Windows 10 client only systems" [M7] | "Starting in Windows 10, use either … WHCP or attestation signing" [M6]; "An attestation signature from Microsoft indicates that Windows trusts the driver" [M4] |
| What the policy accepts | "signed through the Microsoft WHCP certification process", with HLK steps [M1][M2] | Silent on attestation [M1][M2]; question unanswered [M2]; current Npcap, WinpkFilter and XDP releases are attestation-marked [X] and no block reports were found [F4]. If they load, that could also be through the allow list **(inference)** |
| Why WinDivert is blocked | "appears to reject its legacy cross-signing" [W1] | The file is Microsoft attestation-signed [X]; error 1275 with no event 3077 [F1] |
| Attestation on Windows Server | "Windows Server 2016 and greater doesn't accept attested … submissions" [M4] | A 2019 test reported an attestation-signed driver loading on Server 2016 and 2019; Secure Boot state unclear [W7] |
| Per-driver exception | "no way to bypass the policy for individual drivers" [M1]; spec section 14 says the same | An App Control policy signed by the device's Secure Boot key owner can trust custom kernel signers, on a clean install, all editions except Home [M3]. Ruled out for this project: it means adding a policy to the machine, which AGENTS.md forbids, and spec section 14 does not recommend changing the policy (8.4) |
| Removing the policy | `CiTool.exe --remove-policy` then restart, from the July 2026 update [M1] | Fails with 0x80070005 or 0x80070002 on 26300-series builds [F1][F2]; several reports that the policy stays active with Secure Boot off, one to the contrary [F2] |
| Longevity of old drivers | "old WinDivert drivers should continue to work forever" [W6] | 2026 block reports [W1][F1] |
| EV certificate for a hobby project | "there's no route for a hobbyist open-source project" [F2] | "Sole Proprietor EV" product [C1]; OSSign's offer [C4] |
| Timestamp on WinDivert's signature | An expired certificate does not matter, because the signature is timestamped [W5] | The sponsor signature has a timestamp; none was found on the Microsoft signature [X]. The two probably speak of different signatures **(inference)** |
| EV certificate price | $349 a year [C1] | $696 or $972 a year, type unclear [C2]; from $536.25 a year on five years [C3]; "$300" and "$400" in forum posts [M12][F2] |

## 10. Effect on each spec section

Option 1 is the newly signed WinDivert build; option 2 is WinpkFilter; option 3 is our own driver. All entries are **(inference)** from the spec text and the sources above.

| Spec section | Option 1 | Option 2 | Option 3 |
| --- | --- | --- | --- |
| 1. Summary | "Official signed binaries" becomes "built from pinned upstream source and signed by Microsoft for this project". "No kernel code to write or sign" becomes "none to write". With attestation only, Windows Server support conflicts with [M4]. ARM64 becomes possible | The driver decision changes to a proprietary dependency with a licence cost. Layer 2 faults become possible. ARM64 possible [B2] | The non-goal "A custom kernel driver" is reversed |
| 2. Architecture | None | Packet path works on frames, per adapter. The Tracker thread reads ETW and IP Helper, not SOCKET and FLOW handles. "Traffic no rule can match never leaves the kernel" holds only as far as WinpkFilter's static filters can express the rules; the rest is diverted to user mode | Little, if the driver copies WinDivert's model |
| 3. WinDivert integration | Lifecycle and licensing: "Ship the unmodified, signed" files becomes "ship our build"; pin its hash; verify the Microsoft signature, since the sponsor signature differs or is absent; modified-version notices. Re-verify the driver behaviours if built from master and not from the 2.2.2 tag. If the driver is renamed: `WinDivert.dll` is rebuilt too; "no reinjection loops" and handle priorities no longer hold between our driver and another tool's stock WinDivert; the uninstall check through Reflect no longer sees other users | Rewritten in full: no layer handles, no REFLECT, no driver-side PIDs, no compiled WinDivert filter in the kernel (the `badwire-core` evaluator does the matching in user mode, behind coarse static driver filters), different rules for loopback, offload, fragments, timestamps and reinjection loops. The driver is installed as an adapter filter, not self-installed on first open | Rewritten against our own interface; semantics can be kept |
| 4. Impairment modules | None | `socket_block` is lost, or rebuilt on user-mode WFP filters. That is acceptable only if the filters are bound to the service process, for example in a dynamic WFP session, so that they vanish when it dies (not sourced); a persistent filter would outlive a crash and break the first fail-open rule of section 10. A second open point: the spec's Socket block handle filters by target process ID (section 3), and non-matching processes are never affected (section 5). How a user-mode WFP filter would be limited to the target process IDs is not known; I did not read the WFP filter-condition pages. If it can match only by application path, it would hit every process of that program **(inference, not sourced)**. Treat `socket_block` as lost under option 2 until both points are shown (open question 22). MTU and large-segment handling re-derived. Packet modules unaffected | `socket_block` rebuilt in the driver |
| 5. Targeting and rules | None | The `filter:` escape hatch is evaluated in user mode only. Application targeting is less exact; `classify_grace` needs new values. Loopback `side` targeting is probably lost. Gateway mode has no Forward handle | None, if the driver supplies the same events |
| 6. Scenarios | None | `explain` prints static adapter filters, not a compiled WinDivert filter | Depends on the filter design |
| 7. Control interfaces | `doctor` expects the new signer and driver name | `doctor` loses the list of other WinDivert users and gains adapter-binding checks | `doctor` checks our driver |
| 8. Observability | None | Capture timestamps come from user mode; `user_mode_latency` is redefined | None |
| 9. GUI | None | Hide lost features | None |
| 10. Safety and security | A new build has a new file hash, as an upstream release would. If renamed: the driver also leaves detections keyed on the name WinDivert, which touches "The tool never tries to evade detection"; other WinDivert tools are not visible through Reflect; and the Data handle's priority no longer orders us against them. The rename decision needs a person's review (open question 18). Never rename to get past a block (section 2.4) | Fail-open must be re-proved: confirm that traffic flows when the service dies. This is a go or no-go condition (8.2). Protected ports must map to static driver filters, and T-SAFE-2 must show that the exclusion still holds | Kernel attack surface is ours: device access control, input validation, security review. Fail-open must be designed in and proved: diversion ends when the handle closes or the watchdog fires |
| 11. Performance | None | All targets re-measured. The target for traffic no rule can match ("Never diverted") is at risk | All targets re-measured |
| 12. Testing | T-DRV-1 and T-DRV-2 repeat on our build. If the driver source differs from 2.2.2 (the provider change for the HLK, the issue 408 fix, a new driver name), the handle-close fail-open behaviour and T-SAFE-1 to T-SAFE-3 are proved again on that build. An HLK run is added to the release steps if certification is needed. The run on the Windows Server VM, a secondary target, shows whether an attestation-signed build is enough there | T-FILT-1 loses its oracle unless `WinDivert.dll` is kept for tests. T-DRV-1 and T-DRV-2 are rewritten for the new driver. T-SAFE-1, T-SAFE-2 and T-SAFE-3 must be proved again. T-APP-3 and T-APP-6 are at risk, because bind and connect events no longer arrive before the first packet. T-GW-1 is redone. Loopback cells of T-APP-7 and T-MATRIX probably fail. Tier 1 keeps its engine tests; tests of driver-filter compilation change | New driver test suite, Driver Verifier, HLK |
| 13. Milestones | "Steps a person does" gains: decide the legal entity, buy the EV certificate, register, run the lab, submit each build. Release dates depend on Microsoft. The M9 gate "full suite green on Windows 11 and Windows Server" depends on the signing level | M1 backend, M5 Tracker and M8 gateway are redone. A licence purchase is a person step | A driver milestone is added before M1 can close on real traffic; the person steps of option 1 apply too |
| 14. Risks | Rewrite the policy text: the published driver is attestation-signed, and the open point is whether attestation is accepted. Add the account as a risk. The risk "Another tool loads a different WinDivert version" changes if the driver is renamed | New risks: vendor dependency, licence terms, loopback | New risks: kernel defects, HLK failures |

The driverless stopgap, if it is ever built, would change section 4 (only `rate`, `blackhole`, `outage` and adapter actions remain, and `rate` only if a mechanism bound to the process is found), section 5 (targets limited to what the Windows features can match), section 10 (the fail-open table and the protected ports; see section 5.6) and section 12 (T-SAFE-1 to T-SAFE-3 on the stopgap).

Changes to the spec that apply even with no fallback:

- Windows Server. The published drivers are attestation-signed [X]. Microsoft says Windows Server 2016 and later loads only HLK-tested drivers [M4]; a 2019 field test says an attestation-signed driver loaded [W7]. The Server platforms in section 1, the Server VM in section 12 and the M9 gate in section 13 rest on this. T-DRV-1 on the Server VM settles it.

- The "Unknown" item should add: whether the policy accepts Microsoft attestation signatures, and which mechanism blocks 2.2.2-A.
- "No per-driver exception" stays as it is [M1]. The custom kernel signers route [M3] exists, but it is ruled out for this project (8.4), so it should not be added to the spec as an option.
- 2.2.2 and 2.2.1 have one variant each; only 2.2.0 has three [W2].
- Evaluation needs two restarts on Windows Server, not three [M1].

## 11. Open questions

For M0-01:

1. Which mechanism blocks 2.2.2-A (section 2.4)? Does it happen on Windows 11 24H2 or 25H2, or only on 26300-series builds?
2. Does a recent attestation-signed driver load under enforcement?
3. Does the missing timestamp on WinDivert's Microsoft signature matter? The reader does find such timestamps on other drivers (section 12).

For the owner:

4. Can the project register for the Hardware Dev Center? Under which legal entity? Is a "Sole Proprietor EV" certificate accepted?
5. Will upstream release a signed build with the issue 408 fix, and at which signing level? Someone has to ask on the tracker.
6. Does OSSign accept this project, and on what terms and timescale?
7. Will NT Kernel Resources allow the WinpkFilter driver to be bundled with an MIT OR Apache-2.0 project, under which tier and at what price? May the project ship the vendor's pre-compiled signed driver as it is, or must it ship a custom build that the project gets signed? Would the vendor certify a build through the HLK, which its page leaves to the customer [B2]?
8. Legal review of section 4.5, in particular the replaceable-library duty when only Microsoft can sign.

Not found or not verified:

9. Any Microsoft statement on attestation signatures under the Windows Driver Policy.
10. Fees and turnaround times for Hardware Dev Center registration and submissions.
11. The cost of an HLK lab, whether a WFP driver's test client may be a virtual machine in practice, and which HLK versions one submission must cover for Windows 10 through Windows Server 2025.
12. Whether the portal's malware scan would flag a WinDivert build today.
13. The contents of the policy's allow list. It was not examined; reading the policy on the host is the owner's step (H-3). M0-01 can read it in the VM (section 2.4). It matters twice: for any control driver, and for the 2019 sponsor certificates of the 2.2.0 variants.
14. WinpkFilter: loopback; how well IPv6 and forwarded traffic are handled; behaviour when the controlling process dies.
15. Npcap's feature list, Wintun, Portmaster's and Fort's drivers, `windows-drivers-rs`: not read.
16. Comments 17 to 26 on the Microsoft announcement [M2].

Needs a person's review before anything is built on it:

17. If the block proves deliberate (sections 2.4 and 8.4): whether the project supports the affected Windows builds at all, and whether any other backend is legitimate there. No option in this document is offered as a way around such a block.
18. Whether to keep upstream's driver name (section 4.5). A new name takes the driver out of detections keyed on the name WinDivert, so the decision falls under spec section 10, Coexistence.
19. Whether a driverless stopgap can meet the fail-open rules (section 5.6).
20. The licence reading in section 4.5 (question 8).
21. For the owner: must the first release support 26300-series builds, if WinDivert loads on Windows 11 24H2 and 25H2 and not there (section 8.1, row 2)?
22. Under option 2: can a user-mode WFP filter be limited to the target process IDs, and bound to the service process so that it vanishes on a crash (section 10, row 4)? Not researched.

## 12. Sources

All read on 13 December 2026.

Microsoft:

- [M1] "The Windows Driver Policy", Microsoft Support. https://support.microsoft.com/topic/ecd2a78c-750c-415d-93f2-e37302ce0443 (read 2026-12-13; raw page text checked)
- [M2] "Advancing Windows driver security: Removing trust for the cross-signed driver program", Windows IT Pro Blog, 26 March 2026, updated 22 October 2026. https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-driver-security-removing-trust-for-the-cross-signed-driver-pro/4504818 (read 2026-12-13; raw page text checked)
- [M3] Custom kernel signers, updated 17 November 2026. https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/custom-kernel-signers (read 2026-12-13)
- [M4] Driver signing options, updated 14 April 2026. https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings (read 2026-12-13)
- [M5] Attestation signing of Windows drivers, updated 14 April 2026. https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation (read 2026-12-13)
- [M6] Questions and answers on the deprecation of software publisher certificates and cross-certificates, updated 31 March 2026. https://learn.microsoft.com/en-us/windows-hardware/drivers/install/deprecation-of-software-publisher-certificates-and-commercial-release-certificates (read 2026-12-13)
- [M7] Driver signing policy, updated 18 July 2025. https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later- (read 2026-12-13)
- [M8] Page on validating the Microsoft signature of a driver, updated 14 April 2026. https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-validate (read 2026-12-13)
- [M9] Support policy for third-party kernel-level software that is attestation-signed, updated 24 February 2026. https://learn.microsoft.com/en-us/troubleshoot/windows-server/setup-upgrade-and-drivers/support-policy-third-party-kernel-level-attestation (read 2026-12-13)
- [M10] Registering for the Hardware Developer Program, updated 13 August 2026. https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/hardware-program-register (read 2026-12-13)
- [M11] Driver code signing requirements, updated 26 August 2026. https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs (read 2026-12-13)
- [M12] Microsoft Q&A on verifying for the hardware program with Azure Trusted Signing, asked 21 April 2026, answered 22 April 2026. https://learn.microsoft.com/en-us/answers/questions/5866910/hardware-program-verification-using-azures-trusted (read 2026-12-13)
- [M13] Windows HLK prerequisites, updated 19 February 2025. https://learn.microsoft.com/en-us/windows-hardware/test/hlk/getstarted/windows-hlk-prerequisites (read 2026-12-13)
- [M14] WFP drivers testing prerequisites for the HLK, updated 5 November 2020. https://learn.microsoft.com/en-us/windows-hardware/test/hlk/testref/windows-filtering-platform--wfp--drivers-testing-prerequisites (read 2026-12-13)
- [M15] "HLK Testing Updates for Software and Filter Drivers", 24 February 2026, updated 8 April 2026. https://techcommunity.microsoft.com/blog/windowsdriverdev/hlk-testing-updates-for-software-and-filter-drivers/4495781 (read 2026-12-13)
- [M16] Microsoft Q&A answer of 2 March 2026 on a WFP callout driver failing the 25H2 HLK. https://learn.microsoft.com/en-us/answers/a/12641650 (read 2026-12-13)
- [M17] WHCP specifications and policies, updated 18 November 2025. https://learn.microsoft.com/en-us/windows-hardware/design/compatibility/whcp-specifications-policies (read 2026-12-13; the linked documents were not opened)
- [M18] Microsoft recommended driver block rules, updated 8 October 2026, and the list it links. https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules and https://aka.ms/VulnerableDriverBlockList (read 2026-12-13)
- [M19] "Packet Injection Functions", updated 18 July 2025. https://learn.microsoft.com/en-us/windows-hardware/drivers/network/packet-injection-functions (read 2026-12-13)
- [M20] "Metadata fields at each filtering layer", updated 18 July 2025. https://learn.microsoft.com/en-us/windows-hardware/drivers/network/metadata-fields-at-each-filtering-layer (read 2026-12-13)
- [M21] "New-NetQosPolicy", updated 14 May 2025. https://learn.microsoft.com/en-us/powershell/module/netqos/new-netqospolicy (read 2026-12-13)
- [M22] "System Error Codes (1000-1299)", updated 16 July 2025. https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1000-1299- (read 2026-12-13)

WinDivert:

- [W1] Issues 414 and 413. https://github.com/basil00/WinDivert/issues/414 (read 2026-12-13, page and API)
- [W2] Releases and commit list. https://github.com/basil00/WinDivert/releases (read 2026-12-13, through the API)
- [W3] Issue 395, maintenance status. https://github.com/basil00/WinDivert/issues/395 (read 2026-12-13, API)
- [W4] Issue 408, crash at driver load. https://github.com/basil00/WinDivert/issues/408 (read 2026-12-13, API)
- [W5] Issues 401 and 397, expired signatures. https://github.com/basil00/WinDivert/issues/401 (read 2026-12-13, API)
- [W6] Issue 255. https://github.com/basil00/WinDivert/issues/255 (read 2026-12-13, API)
- [W7] Issue 53, driver signing. https://github.com/basil00/WinDivert/issues/53 (read 2026-12-13, API)
- [W8] Issue 239, HLK run. https://github.com/basil00/WinDivert/issues/239 (read 2026-12-13, API)
- [W9] Issues 236 and 379, ARM64. https://github.com/basil00/WinDivert/issues/379 (read 2026-12-13, API)
- [W10] Project page. https://reqrypt.org/windivert.html (read 2026-12-13)
- [W11] Licence. https://raw.githubusercontent.com/basil00/WinDivert/master/LICENSE (read 2026-12-13)

Field reports:

- [F1] https://github.com/Flowseal/zapret-discord-youtube/issues/18082 (read 2026-12-13, API)
- [F2] WinBtrfs issues 833, 823 and 796. https://github.com/maharmstone/btrfs/issues/833 (read 2026-12-13, API)
- [F3] https://github.com/gerhart01/LiveCloudKd/issues/27 (read 2026-12-13, API)
- [F4] GitHub issue searches on 13 December 2026 through https://api.github.com/search/issues, among them `repo:nmap/npcap blocked 3077`, `repo:wiresock/ndisapi policy` and `WinDivert WHCP`, and searches across projects that use WinDivert for the policy name, error 1275 and events 3076 and 3077. The full list of queries was not kept. A search that finds nothing proves little.

Other backends:

- [B1] ndisapi repository, README and release list. https://github.com/wiresock/ndisapi (read 2026-12-13)
- [B2] Windows Packet Filter product and licensing pages. https://www.ntkernel.com/windows-packet-filter/ and https://www.ntkernel.com/windows-packet-filter/licensing/ (read 2026-12-13; the quotations are from the raw page text)
- [B3] XDP for Windows, `readme.md` and the files under `docs/` on the main branch. https://github.com/microsoft/xdp-for-windows (read 2026-12-13)
- [B4] eBPF for Windows, README and release list. https://github.com/microsoft/ebpf-for-windows (read 2026-12-13)
- [B5] Npcap licence, the `LICENSE` file of https://github.com/nmap/npcap (read 2026-12-13, raw file)
- [B6] Repository metadata for https://github.com/safing/portmaster and https://github.com/tnodir/fort (read 2026-12-13, API)

Certificates and signing services:

- [C1] https://www.ssl.com/products/software-integrity/code-signing/ev/ (read 2026-12-13; raw page text checked)
- [C2] https://www.digicert.com/signing/code-signing-certificates (read 2026-12-13, through a summarising fetch only; a direct fetch was refused)
- [C3] https://www.sectigo.com/ssl-certificates-tls/code-signing (read 2026-12-13; raw page text checked)
- [C4] https://ossign.org/ (read 2026-12-13; text taken from the site's script bundle, because the page is rendered by script)

Licence texts:

- [L1] GNU LGPL version 3, sections 2 and 4. https://www.gnu.org/licenses/lgpl-3.0.txt (read 2026-12-13)
- [L2] GNU GPL version 3, sections 1, 5 and 6. https://www.gnu.org/licenses/gpl-3.0.txt (read 2026-12-13)

### [X] Files inspected

Method: each file was downloaded on 13 December 2026, unpacked with 7-Zip, and its Authenticode data was parsed with the .NET `SignedCms` class to list every signature, its certificate chain, the signing certificate's enhanced key usages and any timestamp. No file was executed, installed or loaded. Nothing downloaded is in the repository. The reader is a throwaway script. It does read timestamps on nested signatures: it reports an RFC 3161 timestamp of 20 October 2026 on the nested Microsoft signature of `npcap.sys`, and none on the nested Microsoft signature of `WinDivert64.sys`. A kind of timestamp that the script does not know could still be present.

| File | Source | SHA-256 |
| --- | --- | --- |
| `WinDivert-2.2.2-A.zip` | https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip | `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15` |
| its `x64/WinDivert64.sys` (94,144 bytes) | | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |
| `WinDivert-2.2.1-A.zip` | same release path, tag v2.2.1 | `cf78031e9de3948e65a7d1ef197dbc3c9d4d67c5ac6a220f3b8a1c540b5e5dfd` |
| its `x64/WinDivert64.sys` | | `8248306bcc5fae20fd4f3d5c44f962c85cddbe020b34a1799350ce2034154b7d` |
| `WinDivert-2.2.0-A.zip` | same release path, tag v2.2.0 | `2a7630aac0914746fbc565ac862fa096e3e54233883ac52d17c83107496b7a7f` |
| its `x64/WinDivert64.sys` | | `5c3e7bbb06ebb134bed7b1231fdf3139a2052cbe5e8c8418e54237933b51bb4e` |
| `WinDivert-2.2.0-B.zip` | same | `9314cc87a362476e71f0818399fea57d05fd75ab33019962ed909cc5919a234c` |
| its `x64/WinDivert64.sys` | | `d996bfeaeee6065c68e7898105e84639511e0a64efc5b975efdb7b2b09a55e33` |
| `WinDivert-2.2.0-C.zip` | same | `bb66d1a8fa068c91fd9ec0710288da882464552e211fa8f903c8f0185880f915` |
| its `x64/WinDivert64.sys` | | `66b458d7ad2ea9db7771f656892bf95a330cf243f4914cd01fbcdbd3b3eaacc3` |
| `npcap-1.90.exe` | https://npcap.com/dist/npcap-1.90.exe | `682b57e1c05ef375931975c9d6ded40888f4bfdf9f4b11571e654f962f1199b6` |
| its `npcap.sys` | | `e8efe9f5d6367c4a244583371f7b928ef544eb69ce7ad70fc96964697e5062f5` |
| `Windows.Packet.Filter.3.6.2.1.x64.msi` | https://github.com/wiresock/ndisapi/releases/download/v3.6.2/Windows.Packet.Filter.3.6.2.1.x64.msi | `9c388c0b7f189f7fa98720bae2caecf7d64f30910838b80b438ecf8956b8502c` |
| its Windows 10 x64 driver | | `8623a9c34531cf73de4286ad518b84af03a331c78959769a1ca38723e3258984` |
| XDP for Windows runtime package 1.4.0, x64 | https://api.nuget.org/v3-flatcontainer/microsoft.xdp-for-windows.runtime.x64/1.4.0/microsoft.xdp-for-windows.runtime.x64.1.4.0.nupkg | `f78f091c3eda1d17d2bf4f7e0ddc593fbea1daac6a53ca69de2f1854e8070d23` |
| its `xdp.sys` | | `d614cbca24c58f5ffb5770050f4f7c1da1f5b58a27084d1bde4be4741bc33dad` |
| eBPF for Windows 1.8.0 x64 MSI | https://github.com/microsoft/ebpf-for-windows/releases/download/v1.8.0/ebpf-for-windows.x64.1.8.0.msi | `f3e6269dfe8e5b51650cb90a8931f29dc39602408d3813218194291ecd375d54` |
| its `eBPFCore.sys` | | `83e9a30f0e2218c42c8d86a203695cfdb804ade38273e9032a2a386066a58d51` |
| its `NetEbpfExt.sys` | | `6f269e298a7a4855ba3e781429ab4163494a85a5c0bc3bfe0810148a5c4fc260` |
| Vulnerable driver blocklist archive | https://aka.ms/VulnerableDriverBlockList | `381e9c886c6f1b1eafe23597d5d92a538e69ac26f031f96ae07433acdae82b43` |
| its `DriverPolicy_Enforced.xml`, version 10.0.29545.0 | | `b772c4aacffac4130c36fc71c13f3b18b442a827887815417d211579e02f32e3` |
