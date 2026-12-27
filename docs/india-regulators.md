# Indian regulators and cryptography

Checked on 2026-12-27. Every item below comes from the issuer's own site (`*.gov.in`). Quotes are in `knowledge/frameworks/*.yaml`. Dates are in `internal/deadlines`.

## Short answer

No Indian regulator has set a binding post-quantum (PQC) date as of 2026-12-27.

Two official documents recommend dates. Both are guidance, not rules:

- The DST "Quantum-Safe Ecosystem in India" roadmap (May 2026).
- The RBI Q-SAFE committee report (9 December 2026).

qshift ships those dates with `status: guidance`. It never presents them as a legal deadline.

## Dated obligations

No row here is a binding obligation. The "Status" column says so.

| ID in qshift | Date | What the source says | Issuer | Status |
|---|---|---|---|---|
| IN-RBI-QSAFE-CBOM-2027 | 2027-12-31 | Baseline inventory (CBOM) of critical systems | RBI Q-SAFE committee | guidance |
| IN-RBI-QSAFE-SHORT-2027 | 2027-12-31 | "Short-term actions" by December 2027 | RBI Q-SAFE committee | guidance |
| IN-RBI-QSAFE-MEDIUM-2028 | 2028-12-31 | "Medium-term actions" by December 2028 | RBI Q-SAFE committee | guidance |
| IN-RBI-QSAFE-LONG-2029 | 2029-12-31 | "Long-term actions" by December 2029 | RBI Q-SAFE committee | guidance |
| IN-DST-CII-M1-2027 | 2027-12-31 | CII sectors incl. BFSI: preparatory stage (CBOM, risk assessment) | DST roadmap | guidance |
| IN-DST-CII-M2-2028 | 2028-12-31 | CII sectors: migrate high-priority systems | DST roadmap | guidance |
| IN-DST-CII-M3-2029 | 2029-12-31 | CII sectors: resiliency for all systems | DST roadmap | guidance |
| IN-DST-ENT-M1-2028 | 2028-12-31 | Other enterprises: preparatory stage | DST roadmap | guidance |
| IN-DST-ENT-M2-2030 | 2030-12-31 | Other enterprises: high-priority migration | DST roadmap | guidance |
| IN-DST-ENT-M3-2033 | 2033-12-31 | Other enterprises: resiliency for all systems | DST roadmap | guidance |

Notes:

- The RBI report gives "December 2027/2028/2029" and, for the CBOM, the exact day 2027-12-31. For month-only dates qshift uses the last day of the month.
- The DST report says the roadmap "defines the recommended milestones". It says sectoral regulators are the ones to "give specific and binding mandates".
- The RBI report says the DST and other national programmes "are recommendations and enabling programmes, not RBI directions". It also says the scope and reporting duties for banks "would need to be defined by RBI". RBI has not done that in anything we found.
- Both reports also give procurement dates by financial year (ask vendors for a CBOM from FY 2026-27, make it mandatory from FY 2027-28). A financial year is not a day, so qshift does not encode them as dates. They are quoted in the YAML.

## What each regulator has published

### RBI (Reserve Bank of India)

- **Q-SAFE committee report**, 9 December 2026. Status: guidance (committee recommendations, 21 of them). It covers a living CBOM, crypto-agility, key and certificate lifecycle automation, and phased PQC migration. It does not require anything by itself. [Report page](https://www.rbi.org.in/scripts/PublicationReportDetails.aspx?UrlPage=&ID=1330). The committee was set up by [press release of 25 May 2026](https://www.rbi.org.in/scripts/BS_PressReleaseDisplay.aspx?prid=62803).
- **Master Direction on IT Governance, Risk, Controls and Assurance Practices**, RBI/2023-24/107, 7 November 2023. Status: in force from 1 April 2024. Paragraph 16 says key length, algorithms, cipher suites and protocols "shall be strong" and must follow standards that are "not deprecated". It does not mention PQC. [Text](https://www.rbi.org.in/scripts/BS_ViewMasDirections.aspx?id=12562).

### SEBI

- **CSCRF**, circular SEBI/HO/ITD-1/ITD_CSC_EXT/P/CIR/2024/113, 20 August 2024. Status: in force. "Box Item 7" says regulated entities "shall" keep a cryptographic asset inventory, plan for assets that can and cannot move to PQC, and "enhance their crypto-agility". It gives no date. Annexure-I says TLS "should be used" for sensitive data in transit. Later SEBI circulars amend the CSCRF; we read only the original. [PDF](https://www.sebi.gov.in/sebi_data/attachdocs/aug-2024/1724326790365.pdf).
- **CSCRF FAQs**, 11 June 2025. Status: guidance. SEBI says the FAQs are not a binding interpretation. FAQ 13 says the inventory "shall include keys, certificates, algorithms". [PDF](https://www.sebi.gov.in/sebi_data/faqfiles/jun-2025/1749647139924.pdf).

### IRDAI

- **Information and Cyber Security Guidelines, 2026**, IRDAI/GA&HR/CIR/MISC/51/4/2026, 6 April 2026. Status: in force. Policy 2.12 covers cryptographic controls and key lifecycle. The amendments list adds a new audit control that asks whether the entity keeps "an up-to-date inventory of its cryptographic assets" to prepare for "postquantum" cryptography. No date. [Document page](https://irdai.gov.in/en/document-detail?documentId=9189223).

### IFSCA (GIFT City)

- **Cyber guidelines for Market Infrastructure Institutions**, Circular IFSCA-CSD/MSC/2/2026-DCS, 20 April 2026. Status: in force from 1 April 2026 per the press release. The press release says MIIs "must conduct annual Cryptographic Risk Assessments and establish roadmaps" for PQC standards. We read the press release only, not the circular. [Press release](https://ifsca.gov.in/CommonDirect/ViewFile?id=d575554ec59b09e7fde503d3a8d621a7&fileName=Press_Release__MII_Guidelines_200426_20260420_0619.pdf). The March 2025 baseline guidelines for all IFSC entities have no cryptography wording.

### DST (National Quantum Mission)

- **Quantum-Safe Ecosystem in India: Roadmap to Quantum Resiliency**, May 2026. Status: guidance. It is the source of the national milestones above. It asks RBI, SEBI and other regulators to issue sector guidance. [PDF](https://www.dst.gov.in/static/uploads/2026/07/dba5f97fa8f4c8db5ef668306548a470.pdf).

### CERT-In (MeitY)

- **Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM**, version 2.0, dated 9 July 2025. Status: guidance. It asks government, public sector and essential-service bodies to require CBOMs in procurement, and to keep them current. Section 8.4.2.2 asks for strict TLS settings and automated certificate lifecycle. The CERT-In portal shows 3 October 2024 for the same title; the PDF says 9 July 2025. This is more than 12 months old. [PDF](https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf).

### CCA (Controller of Certifying Authorities)

- **X.509 Certificate Policy for India PKI**, version 1.10, 14 July 2025. Status: in force. Paragraph 6.1.5 lists 2048-bit RSA or ECDSA P-256 with SHA-256 for subscriber, SSL and device certificates and for CA certificates. It has no PQC wording. This matters for qshift: an Indian CA that follows this policy may issue P-256 CA keys, which Chrome stops trusting on 2027-03-15. This is our inference, not a CCA statement. [PDF](https://cca.gov.in/sites/files/pdf/guidelines/CCA-CP.pdf).

### TEC (Department of Telecommunications)

- **Technical Report: Migration to Post-Quantum Cryptography**, TEC 910018:2025, release 1.0, January 2025. Status: guidance (technical report, consensus of a committee). Says TLS and similar protocols "must be updated to support PQC algorithms". More than 12 months old. [PDF](https://www.tec.gov.in/pdf/TR/Final%20technical%20report%20on%20migration%20to%20PQC%2028-03-25.pdf).

## What qshift maps

Each control in `knowledge/frameworks/*.yaml` has a `maps_to` list. The tags are fixed:

| Tag | Meaning |
|---|---|
| `inventory` | Keep a list of cryptographic assets (CBOM). Maps to `qshift scan` and CBOM output. |
| `key-management` | Key lifecycle: generation, storage, rotation, destruction. |
| `tls-config` | Strong protocols, ciphers and algorithms on transport links. Maps to `probe` and TLS config findings. |
| `certificate-lifecycle` | Issuing, renewing and revoking certificates. |
| `crypto-agility` | Ability to change algorithms without a redesign. |
| `pqc` | Post-quantum planning or migration. |

A tag means the quoted text is about that topic. It does not mean qshift proves compliance. Quotes are checked against the source text when the files are generated.

## Not verified

These were mentioned in search results or other pages. We could not read them from a primary source, so they are not shipped.

- **RBI Q-SAFE report as a PDF.** The PDF on `rbidocs.rbi.org.in` returns a bot check. The text we quote comes from the same report as shown on RBI's own publication page. The status wording (recommendations, not directions) is our reading; the report does not state its legal status in one sentence.
- **IFSCA MII circular IFSCA-CSD/MSC/2/2026-DCS.** We found only the press release on ifsca.gov.in. The circular text and any PQC dates in it are unread. IFSCA's March 2026 amendment to the baseline guidelines is also unread.
- **CERT-In white paper CIWP-2025-0002 and advisory CIAD-2026-0063** (PQC migration advice, ML-DSA, hybrid). The pages returned an error or a bot check.
- **CCA draft on quantum-safe algorithms, and a CCA move to RSA-4096.** Mentioned in a PIB press release (HTTP 403 when fetched). We found no CCA document with this text. The CCA policy we read still says 2048-bit RSA or P-256.
- **SEBI statements that it "issued directions" on PQC readiness** (SEBI Annual Report 2025-26) and SEBI's later CSCRF amendment circulars. Not read.
- **RBI Master Direction on Outsourcing of IT Services (2023)**, said to require encryption keys and HSMs to stay under the entity's control. Not read.
- **TEC 91010 (2023 standard), TEC 91011:2026 test guide, TEC draft revision of January 2026, TEC 910028:2025.** Found in search, not read.
- **IDRBT BFSI framework 2026-2030** and **MeitY/NCIIPC** PQC documents. Named in the RBI report; not read.

## So what

Do not tell a customer in India that a PQC date is mandatory. Tell them the recommended milestones are 2027, 2028 and 2029 for banks and CII, and that the first concrete step in every document is a cryptographic inventory. `qshift scan --cbom` already produces that.
