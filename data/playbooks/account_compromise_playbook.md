# Account Compromise and Unauthorized Access Playbook

## 1. Signals
Unusual sign-ins, logins from hosting providers, brute force alerts, dormant account use and impossible travel can all point to account compromise. Confirm whether the login succeeded and what the session accessed.

## 2. Containment
Disable the account or reset the password and revoke all sessions. For VPN access, terminate the session and block the source address. Check the account's group memberships and any exceptions to multi-factor authentication.

## 3. Investigation
Review what the account accessed during the session: file servers, jump servers, mailboxes and cloud applications. Search for the same source address across other accounts. Compare with earlier incidents to find a repeated entry point.

## 4. Root cause categories
Common root causes are missing MFA, MFA exceptions for legacy groups, password reuse, unpatched internet-facing remote access devices and accounts that were not disabled after a contractor left.

## 5. Closure
Record the entry point, the control that failed and whether the same control failed before. Monthly reviews of dormant and contractor accounts are the standard corrective action.
