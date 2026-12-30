# Snort GUI 2.5.1 demo

A preview of version 2.5.1 of my Snort GUI, a web interface for Snort on Linux.

- All alerts, IP addresses, websites, devices and accounts are made up.
- The demo isn't connected to Snort, and nothing you type is sent anywhere. Please don't type real passwords.
- The pages and design are the same as in version 2.5.1. `demo.js` and `demo-data.js` take the place of the Python server.

## First-time setup

The demo opens like a new installation. Every page except Getting Started leads to setup until an administrator exists.

1. Make up a username and a password of at least 12 characters, with uppercase and lowercase letters, a number, and a symbol. **Generate starter username and password** fills these in for you.
2. Type or copy the 12 sample words.
3. Scan the sample QR code with an authenticator app, or use the code `123456`.

**Skip setup**, in the bar at the bottom, goes straight to the demo with the accounts below. **Start again** returns to setup.

## Sign-in after skipping setup

| | |
|---|---|
| Administrator | `demo` |
| Auditor, who can look but not change anything | `auditor` |
| Password for both, and the Ubuntu administrator password | `demo` |
| Authenticator code | `123456` |

If you made your own account, sign in with that instead. The Ubuntu administrator password is always `demo`. Choose **Log out** to see the two-step sign-in or to change to the auditor.

## New since the 2.0 demo

- A moving line with the most important alerts on the Control Panel
- An alert history of several days, with filters, dates and a PDF report
- Watched PCs, with their alerts and website lookups
- A list of restricted websites, and a switch for each rule
- Auditor accounts, an activity log, MAC address warnings and an editor for `snort.conf`

## Different from the real GUI

- The recovery words and authenticator key are fixed samples. The real GUI makes new ones each time.
- `sample.rules` holds a small part of the rules. Changing a rule does not change the made-up alerts.
- Snort doesn't test the rules or `snort.conf` that you save here.
- Your account and changes stay in this browser tab until you close it. Passwords you type are kept only as a salted hash.
