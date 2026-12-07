# Monthly Executive Brief (DRAFT) - forecast window 2026-12-01 to 2026-12-31

*Prepared by IRIS for SOC analyst approval before release to the CISO. Every statement cites a source; figures are recomputed by Python tools.*

## What changed last month and why
- **malware**: 15 tickets against a 3-month average of 5.33 (+181.4%). Most likely explanation: One device or account is creating duplicate tickets (confidence 1.00, P(True) 0.81).
  - 9 of 15 malware tickets (60.0%) came from LAPTOP-0420. [Python tool]
  - Incident IR-2026-038 documents the repeated detections on LAPTOP-0420. [IR-2026-038#case]
  - Ticket INC0001280 (2026-11-03) is one of the malware tickets from LAPTOP-0420. [TICKET-INC0001280]
  - Ticket INC0001281 (2026-11-04) is one of the malware tickets from LAPTOP-0420. [TICKET-INC0001281]
- **phishing**: 32 tickets against a 3-month average of 21.0 (+52.4%). Most likely explanation: More reporting, not more attacks (new reporting channel or awareness campaign) (confidence 1.00, P(True) 0.89).
  - Total tickets changed by 58.7% while phishing changed by 52.4%. [Python tool]
  - 43.8% of phishing tickets came through new channels (report_phish_button). [Python tool]
  - On 2026-11-01: Report Phish button launched in Outlook for all staff. [EVENT:2026-11-01:channel_launch]
  - On 2026-11-01: Cybersecurity awareness month started (November). [EVENT:2026-11-01:awareness_campaign]
- **spam**: 112 tickets against a 3-month average of 70.67 (+58.5%). Most likely explanation: More reporting, not more attacks (new reporting channel or awareness campaign) (confidence 1.00, P(True) 0.94).
  - Total tickets changed by 58.7% while spam changed by 58.5%. [Python tool]
  - 35.7% of spam tickets came through new channels (report_phish_button). [Python tool]
  - On 2026-11-01: Report Phish button launched in Outlook for all staff. [EVENT:2026-11-01:channel_launch]
  - On 2026-11-01: Cybersecurity awareness month started (November). [EVENT:2026-11-01:awareness_campaign]
- **unauthorized_access**: 9 tickets against a 3-month average of 4.33 (+107.9%). Most likely explanation: A real increase in attacks of this type (confidence 1.00, P(True) 0.94).
  - unauthorized_access share of all tickets moved from 3.8% to 4.9% (+1.1 points). [Python tool]
  - Severity-weighted volume is 24.0 against a baseline of 14.7. [Python tool]
  - Advisory SAMPLE-ADV-2026-11-01 (2026-11-05) describes the same activity: Active exploitation of VPN appliances and password attacks on remote access. [ADV:SAMPLE-ADV-2026-11-01]
  - Advisory SAMPLE-ADV-2026-10-03 (2026-10-20) describes the same activity: Ransomware operators using stolen credentials for remote access. [ADV:SAMPLE-ADV-2026-10-03]
  - Recent past incident IR-2026-034 (2026-10-15) was the same type. [IR-2026-034#case]
  - Recent past incident IR-2026-029 (2026-08-27) was the same type. [IR-2026-029#case]

## 30-day forecast

| Incident type | Last month | Expected next 30 days | P(above 3-month average) | Escalation risk | Basis |
|---|---|---|---|---|---|
| unauthorized_access | 9 | 11.0 | 98% | High | committed |
| credential_stuffing | 2 | 2.0 | 32% | Medium | stable |
| data_leak | 1 | 1.0 | 26% | Medium | stable |
| ransomware | 1 | 0.3 | 26% | Medium | stable |
| spam | 112 | 112.0 | 100% | Low | committed |
| phishing | 32 | 32.0 | 97% | Low | committed |
| policy_violation | 10 | 10.0 | 42% | Low | stable |
| malware | 15 | 7.0 | 70% | Low | committed |
| ddos | 1 | 1.0 | 26% | Low | stable |

## Recurring root causes in new incidents
- IR-2026-041 repeats the control gap seen in IR-2025-007 (MFA gap, contractor / legacy account, remote access / VPN). [IR-2025-007#root_cause, IR-2026-041#root_cause]
- IR-2026-041 repeats the control gap seen in IR-2026-034 (MFA gap, contractor / legacy account, remote access / VPN). [IR-2026-034#root_cause, IR-2026-041#root_cause]

## Analyst sign-off
- [ ] Figures checked against sources
- [ ] Approved for release to the CISO