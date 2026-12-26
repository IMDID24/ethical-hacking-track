# Ethical Hacking Task 1: Legal scope and isolated lab

**Lab option:** A, the Vidyanta Notice Board practice target, run locally on Ubuntu 24.04.5 LTS. No Docker, VM or proxy.

## How to start it
From the project folder (needs Node.js 20 or newer; I used 22.24.0):

    cd practice-target
    npm install
    npm start

Then open http://127.0.0.1:4871 in the "Lab" Firefox profile. Stop it with Ctrl+C.

## Files
| File | What it is |
|---|---|
| `rules-of-engagement.pdf` | Signed scope, allowed techniques and stop conditions |
| `lab-topology.png` | Diagram with the isolation boundary |
| `lab-record.xlsx` | Lab inventory, isolation checks and session log |
| `evidence/isolation-check.txt` | Output of `check-isolation.js 4871` |
| `evidence/listening-ports.txt` | `ss` output showing the app on 127.0.0.1 only |
| `evidence/phone-test.png` | Phone refused when trying to reach the app |
| `evidence/firewall-status.txt` | Host firewall status |
| `evidence/profile-list.png` | Separate "Lab" browser profile |
| `baseline.json` | File fingerprints taken before any testing |

Network addresses in `isolation-check.txt` were replaced with documentation examples, and the address in the phone screenshot is blacked out. Results are unchanged.
