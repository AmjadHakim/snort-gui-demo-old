# Snort GUI 2.0 demo

A preview of version 2.0 of my Snort GUI, a web interface for Snort 2 on Linux.

- All alerts, IP addresses, websites and accounts are made up.
- The demo isn't connected to Snort, and nothing you type is sent anywhere. Please don't type real passwords.
- The pages and design are the same as in version 2.0. `demo.js` supplies the sample data in place of the Python server.

## First-time setup

The demo opens like a new installation. Every page leads to setup until an administrator exists.

1. Make up a username (3–64 letters, numbers, or `. _ @ -`) and a password. As in the real GUI, the password needs at least 12 characters with uppercase and lowercase letters, a number, and a symbol. **Generate starter username and password** fills these in for you.
2. Copy the sample 12-word recovery phrase into the box below it and tick that you saved it.
3. Scan the sample QR code with an authenticator app, or use the code `123456`.

**Skip setup**, in the bar at the bottom, goes straight to the demo with the account below. **Start again** returns to setup.

## Sign-in after skipping setup

| | |
|---|---|
| Username | `demo` |
| Password (also for the Ubuntu administrator password) | `demo` |
| Authenticator code | `123456` |

If you made your own account, sign in with that instead. The Ubuntu administrator password is always `demo`. Choose **Log out** to see the two-step sign-in.

## Pages

| Page | What it shows |
|---|---|
| `setup.html` | First-time setup of the first administrator |
| `index.html` | Links to the main pages and server IPs |
| `local.html` | Interface and Snort file locations |
| `network.html` | Live alerts with filters, charts, and explanations of what they may mean |
| `dns.html` | DNS lookups, with details and a PDF report |
| `ids.html` | The IP addresses that cause alerts |
| `service.html` | Snort status and controls, which ask for a password and a code |
| `local-rules.html` | Editor for `local.rules`, opened from Service Control |
| `admins.html` | Administrator accounts |

## Different from the real GUI

- The recovery phrase and authenticator key are fixed samples. The real GUI makes new ones each time.
- Account activation for extra administrators and password recovery are not part of the demo.
- Your account and changes stay in this browser tab until you close it. The password is kept only as a salted hash.
