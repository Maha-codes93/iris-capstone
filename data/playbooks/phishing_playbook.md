# Phishing Response Playbook

## 1. Intake
Phishing reports arrive through the Report Phish button, the SOC mailbox, the service desk portal and phone calls. Each report becomes one service desk ticket. When a new reporting channel or an awareness campaign starts, expect the number of reports to rise even if the number of phishing emails does not change; compare phishing tickets with the total number of tickets before calling it a trend.

## 2. Analysis
Check the sender, the links and the attachments in a sandbox. Search the mail gateway for other recipients of the same message. Decide whether anyone clicked a link, entered credentials or opened an attachment.

## 3. Containment
Purge the message from all mailboxes and block the sender domain, URLs and attachment hashes. If credentials were entered, reset the password, revoke sessions and check sign-in logs for the last 7 days. Look for new inbox rules, especially rules that forward mail to external addresses.

## 4. Business email compromise
If a mailbox was used to request payments or bank detail changes, contact finance immediately and stop pending payments. Require call-back verification using a known phone number for every bank detail change.

## 5. Closure
Record whether the email was blocked, reported only, clicked or led to compromise. Share lessons learned with the awareness team. A report that did not lead to compromise is normally Low severity.
