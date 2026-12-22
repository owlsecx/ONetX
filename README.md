<h1 align="center">🦉 ONetX</h1>

<p align="center"><b>Advanced Network Forensic & Traffic Analysis</b><br/>
live connections · sniffer · DNS · port scan · ARP · banner grab · traffic · packet decode · PCAP · GeoIP</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** Capture and scan traffic only on networks you own
> or are explicitly permitted to assess. The live modules require root; the
> offline PCAP analyzer does not.

## 📌 Overview

ONetX is a root-privileged **network forensic console**. It covers **live
connections**, a **raw packet sniffer**, a **DNS resolver**, a **port scanner**,
**ARP discovery**, a **banner grabber**, a **traffic analyzer**, a **packet
decoder**, an **interface monitor** and a **forensic report** — plus an
**offline PCAP analyzer** that needs no root. Results can be enriched with
**GeoIP**, exported to **JSON / TXT / HTML**, and every action is written to an
**audit log**. It runs as an interactive console.

## 💭 Why I built this

Network triage usually means stitching together `ss`, `tcpdump`, `nmap`,
`arp-scan` and a pile of one-off scripts, then formatting the results by hand. I
wanted one console that does the common forensic moves — who's connected, what's
on the wire, what ports and banners answer, who's on the LAN — decodes packets
and whole PCAPs, enriches with GeoIP, and writes an audit trail and clean
JSON/TXT/HTML reports, with an offline PCAP path that doesn't need root at all.

## ✨ Features

- **Live** — connections, raw packet sniffer, interface monitor, traffic analyzer
- **Discovery** — port scanner, ARP discovery, banner grabber, DNS resolver
- **Forensics** — packet decoder, offline **PCAP** analyzer (no root), forensic report
- **Enrichment** — GeoIP lookups, private/public classification
- **Export** — JSON / TXT / HTML reports, custom output directory, audit log
- Interactive console TUI with built-in help

## 📥 Install

```bash
git clone https://github.com/owlsecx/ONetX.git
cd ONetX
pip install .           # installs the `ONetX` command + tqdm
pip install '.[yaml]'   # optional: YAML config / export support
# or: python3 -m onetx
```

Requires **tqdm**; **PyYAML** is optional (YAML config / export).

## 🚀 Usage

```bash
sudo ONetX                           # interactive console (live modules need root)
ONetX --pcap capture.pcap            # offline PCAP analysis (no root)
ONetX --pcap capture.pcap --agree    # skip the authorisation prompt
ONetX --version
```

## 🗂️ Project layout

A Python package (`onetx/`): `colours`, `deps`, `utils`, `banner`, `audit`,
`config_store`, `forensic`, `geo`, `interfaces`, `output`, `live_conn`,
`sniffer`, `dns`, `portscan`, `arp`, `banners`, `traffic`, `decoder`,
`monitor`, `report`, `show_config`, `pcap`, `menu` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ONetX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
