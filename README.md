# Simple TCP Port Scanner

A clean, beginner-friendly, standalone command-line TCP Port Scanner written entirely in Python 3. This educational utility helps developers and cybersecurity students explore networking sockets, domain name resolution, and network mapping mechanics.

---

## Features

- **Flexible Targets:** Accepts both raw IPv4 addresses and alphanumeric domains (resolves domain hostnames automatically).
- **Custom Scan Scope:** Allows users to choose between scanning an inclusive range (e.g., `21-443`) or evaluating explicit specific comma-separated ports (e.g., `22,80,443,8080`).
- **Service Mapping:** Automatically cross-references discovered open ports with standard internet protocols (HTTP, SSH, HTTPS, FTP, etc.).
- **Performance Profiling:** Tracks and reports execution durations down to millisecond precision.
- **Fail-Safe Integrity:** Gracefully intercepts unexpected program exit signals (`Ctrl + C`) without breaking the terminal frame shell.
- **Persistence Storage:** Offers an automated post-scan option to save runtime diagnostics into an external local text report file.

---

## Technologies Used

- **Language Engine:** Python 3
- **Standard Library Modules:** `socket`, `time`, `datetime`, `sys`, `os` (Zero external installation packages required).

---

## Installation & Setup

1. Verify that **Python 3.x** is installed on your local computer machine setup:
   ```bash
   python --version