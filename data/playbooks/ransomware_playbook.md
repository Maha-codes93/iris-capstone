# Ransomware Response Playbook

## 1. Detection and triage
Treat any ransom note, mass file renaming or sudden spike in file write activity as a possible ransomware incident. Confirm the alert with the EDR console and the file server audit log. Record the first affected host, the time of first encryption and the account that ran the encryptor. Declare a major incident if more than one server is affected or if a business-critical service is down.

## 2. Containment
Isolate affected hosts with the EDR network containment feature instead of powering them off, so memory evidence is kept. Disable the account used by the attacker and every account that logged in from the same source address. If the attacker entered through remote access, block the source addresses on the VPN and force a reset of all VPN sessions. Check whether backups are reachable from the compromised network and disconnect them if they are.

## 3. Remote access entry point
Most ransomware cases in our history began with remote access. Verify that every VPN account uses multi-factor authentication and list any exception groups. Any MFA exception on the VPN must be closed before the incident can be closed. Review VPN logs for logins from hosting providers, unusual countries or impossible travel. Compare the entry point with past incidents to find recurring control gaps.

## 4. Eradication and recovery
Rebuild affected servers from known-good images rather than cleaning them. Restore data from offline backups after confirming the backups were not encrypted. Reset passwords for privileged accounts and service accounts that were used on affected servers. Monitor restored servers closely for 14 days.

## 5. Communication
Inform the CISO within one hour of declaring a major incident. Legal and the data protection officer decide on regulatory notification. Do not contact the attacker or pay a ransom without executive and legal approval.

## 6. Post-incident review
Complete the post-incident review within 10 working days. The review must state the root cause, whether the same root cause appeared before, the controls that failed and the corrective actions with owners and dates. Lessons learned are added to the incident knowledge base so they can be retrieved in future incidents.
