# 🔍 Python Network Scanner

An advanced port scanner with vulnerability detection, exploit suggestions, 
and CTF-focused features. Built for learning and authorized security testing.

## Features
- Fast concurrent TCP scanning (200 threads)
- UDP scanning
- Banner grabbing & service detection
- OS fingerprinting (TTL-based)
- CVE & exploit suggestions per open port
- CTF tips for each service
- Host discovery / ping sweep
- Save reports to file

## Requirements
- Python 3
- No external libraries needed (built-in only)

## Usage
```bash
python3 scanner.py
```

## ⚠️ Legal Disclaimer
This tool is intended for **educational purposes** and **authorized security testing only**.

- Only scan systems you **own** or have **explicit written permission** to test
- Unauthorized port scanning may be **illegal** in your country
- The author is not responsible for any misuse or damage caused by this tool
- This is not a replacement for professional security tools like Nmap

## Legal targets to practice on
- Your own machine: `localhost` or `127.0.0.1`
- [HackTheBox](https://hackthebox.com) machines (after connecting to VPN)
- [TryHackMe](https://tryhackme.com) rooms
- [scanme.nmap.org](http://scanme.nmap.org) (Nmap's official test host)

## Author
Sudipto Halder