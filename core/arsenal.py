"""
SCANIX security-tool arsenal.

This is a curated reference catalogue of the 100 tools requested for the
project. Only the tools marked ``integrated`` are executed by SCANIX, and only
when the external-toolchain module is enabled. Everything else is reference
material: the app can report whether a binary is installed, but it never runs
offensive, credential-theft, phishing, C2, wireless or hardware tooling.

The catalogue is data, not an execution plan. Use every tool only on systems
you own or have explicit written permission to test.
"""
from __future__ import annotations

import re
import shutil
from dataclasses import dataclass

RECON = "Reconnaissance & Enumeration"
SCANNERS = "Vulnerability & Web Application Scanners"
EXPLOITATION = "Exploitation & Frameworks"
CREDENTIALS = "Password Cracking & Credential Access"
NETWORK = "Network Analysis, Sniffing & Lateral Movement"
PRIVESC = "Privilege Escalation, Persistence & Evasion"
WIRELESS = "Wireless, RF & Hardware"
FORENSICS = "Reverse Engineering, Forensics & Stress Testing"

CATEGORIES: tuple[str, ...] = (
    RECON, SCANNERS, EXPLOITATION, CREDENTIALS,
    NETWORK, PRIVESC, WIRELESS, FORENSICS,
)

# integrated = wrapped by modules/external.py and eligible to run with --external
# detect     = detected locally, but never executed by SCANIX
# reference  = catalogue-only; manual/authorized use, never executed by SCANIX
MODE_INTEGRATED = "integrated"
MODE_DETECT = "detect"
MODE_REFERENCE = "reference"


@dataclass(frozen=True)
class ArsenalTool:
    number: int
    key: str
    label: str
    description: str
    category: str
    automation: str = MODE_REFERENCE
    install: str = ""
    binaries: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "number": self.number,
            "key": self.key,
            "label": self.label,
            "description": self.description,
            "category": self.category,
            "automation": self.automation,
            "install": self.install,
        }


def T(number: int, key: str, label: str, description: str, category: str,
      automation: str = MODE_REFERENCE, install: str = "",
      binaries: tuple[str, ...] = ()) -> ArsenalTool:
    return ArsenalTool(number, key, label, description, category, automation,
                       install, binaries)


# ---------------------------------------------------------------------------
# 1-15: Reconnaissance & Enumeration
# ---------------------------------------------------------------------------
_RECON: tuple[ArsenalTool, ...] = (
    T(1, "nmap", "Nmap",
      "Network mapper for port scanning, service detection and OS fingerprinting.",
      RECON, MODE_INTEGRATED,
      "winget install Insecure.Nmap / apt install nmap", ("nmap",)),
    T(2, "masscan", "Masscan",
      "High-speed internet-scale TCP port scanner.",
      RECON, MODE_DETECT,
      "Build from source or use your package manager.", ("masscan",)),
    T(3, "amass", "Amass",
      "In-depth attack-surface mapping and subdomain enumeration.",
      RECON, MODE_INTEGRATED,
      "go install github.com/owasp-amass/amass/v4/...@master", ("amass",)),
    T(4, "sublist3r", "Sublist3r",
      "Passive subdomain enumeration through search engines.",
      RECON, MODE_DETECT,
      "pip install sublist3r", ("sublist3r",)),
    T(5, "gobuster", "Gobuster",
      "Directory, file, DNS and virtual-host brute forcing.",
      RECON, MODE_INTEGRATED,
      "go install github.com/OJ/gobuster/v3@latest", ("gobuster",)),
    T(6, "dirb", "Dirb / Dirbuster",
      "Web content scanners for hidden directories and files.",
      RECON, MODE_DETECT,
      "apt install dirb / download DirBuster", ("dirb", "dirbuster")),
    T(7, "ffuf", "ffuf",
      "Fast web fuzzer for directories, parameters and virtual hosts.",
      RECON, MODE_INTEGRATED,
      "go install github.com/ffuf/ffuf/v2@latest", ("ffuf",)),
    T(8, "theharvester", "theHarvester",
      "OSINT collection for emails, subdomains, hosts and employee names.",
      RECON, MODE_DETECT,
      "pip install theHarvester", ("theHarvester", "theharvester")),
    T(9, "maltego", "Maltego",
      "Graphical link-analysis and OSINT investigation platform.",
      RECON, MODE_DETECT,
      "Commercial/GUI; use the vendor installer.", ("maltego",)),
    T(10, "shodan", "Shodan",
      "Search engine for internet-connected devices, banners and exposed services.",
      RECON, MODE_DETECT,
      "pip install shodan (API key required)", ("shodan",)),
    T(11, "recon-ng", "Recon-ng",
      "Modular web reconnaissance framework written in Python.",
      RECON, MODE_DETECT,
      "pip install recon-ng", ("recon-ng",)),
    T(12, "spiderfoot", "SpiderFoot",
      "Automated OSINT collection and threat-intelligence tool.",
      RECON, MODE_DETECT,
      "pip install spiderfoot", ("spiderfoot", "sf.py")),
    T(13, "whatweb", "WhatWeb",
      "Identifies web technologies, CMS platforms and server software.",
      RECON, MODE_INTEGRATED,
      "gem install whatweb / apt install whatweb", ("whatweb",)),
    T(14, "metagoofil", "Metagoofil",
      "Extracts metadata from public documents hosted on a target website.",
      RECON, MODE_DETECT,
      "pip install metagoofil", ("metagoofil",)),
    T(15, "dnsenum", "DNSDumpster / DNSenum",
      "DNS mapping, record lookup and zone-discovery tooling.",
      RECON, MODE_DETECT,
      "apt install dnsenum (DNSDumpster is a web service)", ("dnsenum",)),
)

# ---------------------------------------------------------------------------
# 16-30: Vulnerability & Web Application Scanners
# ---------------------------------------------------------------------------
_SCANNERS: tuple[ArsenalTool, ...] = (
    T(16, "burp", "Burp Suite",
      "Intercepting proxy and web application security testing suite.",
      SCANNERS, MODE_DETECT,
      "Commercial/GUI; use the PortSwigger installer.", ("burp",)),
    T(17, "zap", "OWASP ZAP",
      "Open-source web application scanner and intercepting proxy.",
      SCANNERS, MODE_DETECT,
      "Download from zaproxy.org or use your package manager.", ("zap", "zap.sh")),
    T(18, "nikto", "Nikto",
      "Web server scanner for outdated software and risky files.",
      SCANNERS, MODE_INTEGRATED,
      "apt install nikto / winget install Nikto", ("nikto",)),
    T(19, "openvas", "OpenVAS",
      "Open-source network vulnerability scanner.",
      SCANNERS, MODE_DETECT,
      "Install Greenbone/OpenVAS.", ("openvas", "gvm-cli")),
    T(20, "nessus", "Nessus",
      "Commercial vulnerability assessment scanner.",
      SCANNERS, MODE_DETECT,
      "Commercial; use the Tenable installer.", ("nessus", "nessusd")),
    T(21, "nuclei", "Nuclei",
      "Fast template-based vulnerability scanner with community YAML checks.",
      SCANNERS, MODE_INTEGRATED,
      "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", ("nuclei",)),
    T(22, "wpscan", "WPScan",
      "WordPress security scanner for plugins, themes and users.",
      SCANNERS, MODE_INTEGRATED,
      "gem install wpscan", ("wpscan",)),
    T(23, "skipfish", "Skipfish",
      "Active web application reconnaissance and security scanner.",
      SCANNERS, MODE_DETECT,
      "apt install skipfish", ("skipfish",)),
    T(24, "arachni", "Arachni",
      "Web application security scanner framework.",
      SCANNERS, MODE_DETECT,
      "gem install arachni (legacy project)", ("arachni",)),
    T(25, "acunetix", "Acunetix",
      "Commercial dynamic application security testing scanner.",
      SCANNERS, MODE_DETECT,
      "Commercial; use the vendor installer.", ("acunetix",)),
    T(26, "invicti", "Netsparker (Invicti)",
      "Commercial web vulnerability scanner with proof-based verification.",
      SCANNERS, MODE_DETECT,
      "Commercial; use the Invicti installer.", ("invicti", "netsparker")),
    T(27, "w3af", "W3af",
      "Web application attack and audit framework.",
      SCANNERS, MODE_DETECT,
      "apt install w3af (legacy project)", ("w3af", "w3af_console")),
    T(28, "sqlmap", "SQLMap",
      "Automated SQL-injection detection and database assessment.",
      SCANNERS, MODE_INTEGRATED,
      "pip install sqlmap", ("sqlmap",)),
    T(29, "commix", "Commix",
      "Automated command-injection detection and assessment.",
      SCANNERS, MODE_INTEGRATED,
      "pip install commix", ("commix",)),
    T(30, "xsstrike", "XSStrike",
      "Cross-site scripting detection and payload-generation toolkit.",
      SCANNERS, MODE_DETECT,
      "pip install xsstrike (active payload tool)", ("xsstrike",)),
)

# ---------------------------------------------------------------------------
# 31-45: Exploitation & Frameworks
# ---------------------------------------------------------------------------
_EXPLOITATION: tuple[ArsenalTool, ...] = (
    T(31, "metasploit", "Metasploit Framework",
      "Modular exploitation platform with payloads and auxiliary modules.",
      EXPLOITATION, MODE_REFERENCE, "Authorized lab only; Rapid7 installer.",
      ("msfconsole",)),
    T(32, "msfvenom", "msfvenom",
      "Payload generator and encoder for Metasploit.",
      EXPLOITATION, MODE_REFERENCE, "Included with Metasploit.", ("msfvenom",)),
    T(33, "searchsploit", "SearchSploit",
      "Command-line search utility for the Exploit Database.",
      EXPLOITATION, MODE_DETECT, "apt install exploitdb", ("searchsploit",)),
    T(34, "beef", "BeEF",
      "Browser exploitation framework for client-side testing.",
      EXPLOITATION, MODE_REFERENCE, "Authorized lab only.",
      ("beef", "beef-xss")),
    T(35, "routersploit", "RouterSploit",
      "Exploitation framework for routers, cameras and embedded devices.",
      EXPLOITATION, MODE_REFERENCE, "Authorized lab only; build from source.",
      ("routersploit", "rsf.py")),
    T(36, "set", "Social-Engineer Toolkit (SET)",
      "Framework for authorized phishing and social-engineering simulations.",
      EXPLOITATION, MODE_REFERENCE, "Authorized lab only; use the project installer.",
      ("setoolkit", "set")),
    T(37, "gophish", "Gophish",
      "Open-source phishing campaign and training framework.",
      EXPLOITATION, MODE_REFERENCE, "Authorized training only; vendor release.",
      ("gophish",)),
    T(38, "evilginx2", "Evilginx2",
      "Reverse-proxy framework for adversary-in-the-middle phishing and MFA testing.",
      EXPLOITATION, MODE_REFERENCE, "Authorized lab only; project release.",
      ("evilginx", "evilginx2")),
    T(39, "sqlninja", "SQLNinja",
      "Exploits SQL-injection flaws on Microsoft SQL Server backends.",
      EXPLOITATION, MODE_REFERENCE, "Authorized lab only; legacy project.",
      ("sqlninja",)),
    T(40, "armitage", "Armitage",
      "Java-based GUI front-end for Metasploit.",
      EXPLOITATION, MODE_REFERENCE, "Authorized lab only; project release.",
      ("armitage",)),
    T(41, "cobalt-strike", "Cobalt Strike",
      "Commercial adversary-simulation and red-team platform.",
      EXPLOITATION, MODE_REFERENCE, "Commercial, licensed adversary simulation only.",
      ("cobaltstrike", "cobalt-strike")),
    T(42, "sliver", "Sliver",
      "Open-source cross-platform command-and-control framework.",
      EXPLOITATION, MODE_REFERENCE, "Authorized red-team lab only.",
      ("sliver", "sliver-server", "sliver-client")),
    T(43, "empire", "Empire (Starkiller)",
      "Post-exploitation and C2 framework using PowerShell and Python.",
      EXPLOITATION, MODE_REFERENCE, "Authorized red-team lab only.",
      ("empire", "powershell-empire")),
    T(44, "covenant", "Covenant",
      ".NET-based command-and-control framework for red-team operations.",
      EXPLOITATION, MODE_REFERENCE, "Authorized red-team lab only; build from source.",
      ("covenant",)),
    T(45, "havoc", "Havoc",
      "Modern post-exploitation command-and-control framework.",
      EXPLOITATION, MODE_REFERENCE, "Authorized red-team lab only; build from source.",
      ("havoc",)),
)

# ---------------------------------------------------------------------------
# 46-60: Password Cracking & Credential Access
# ---------------------------------------------------------------------------
_CREDENTIALS: tuple[ArsenalTool, ...] = (
    T(46, "hashcat", "Hashcat",
      "High-speed GPU-accelerated password-hash cracker.",
      CREDENTIALS, MODE_DETECT, "Download from hashcat.net or use your package manager.",
      ("hashcat",)),
    T(47, "john", "John the Ripper",
      "Offline password cracker supporting hundreds of hash formats.",
      CREDENTIALS, MODE_DETECT, "Download from openwall.com or use your package manager.",
      ("john", "john.exe")),
    T(48, "hydra", "THC-Hydra",
      "Network login tester supporting dozens of protocols.",
      CREDENTIALS, MODE_REFERENCE, "Authorized credential testing only; package manager.",
      ("hydra",)),
    T(49, "medusa", "Medusa",
      "Parallel, modular network login tester.",
      CREDENTIALS, MODE_REFERENCE, "Authorized credential testing only; package manager.",
      ("medusa",)),
    T(50, "mimikatz", "Mimikatz",
      "Extracts Windows credentials and Kerberos material from memory.",
      CREDENTIALS, MODE_REFERENCE, "Authorized lab only; credential-theft tool.",
      ("mimikatz",)),
    T(51, "responder", "Responder",
      "LLMNR, NBT-NS and mDNS poisoning for network credential capture.",
      CREDENTIALS, MODE_REFERENCE, "Authorized lab only; network attack tool.",
      ("responder", "Responder.py")),
    T(52, "kerbrute", "Kerbrute",
      "Kerberos pre-authentication brute forcing and username enumeration.",
      CREDENTIALS, MODE_REFERENCE, "Authorized lab only; project release.",
      ("kerbrute",)),
    T(53, "ophcrack", "Ophcrack",
      "Windows password cracker using rainbow tables.",
      CREDENTIALS, MODE_DETECT, "Download from ophcrack.sourceforge.net.",
      ("ophcrack",)),
    T(54, "cewl", "CeWL",
      "Custom wordlist generator that spiders a target website.",
      CREDENTIALS, MODE_DETECT, "gem install cewl", ("cewl",)),
    T(55, "crunch", "Crunch",
      "Wordlist generator based on character sets and lengths.",
      CREDENTIALS, MODE_DETECT, "apt install crunch / build from source.", ("crunch",)),
    T(56, "seclists", "SecLists",
      "Curated collection of usernames, passwords, URLs and fuzzing payloads.",
      CREDENTIALS, MODE_DETECT, "git clone https://github.com/danielmiessler/SecLists",
      ()),
    T(57, "patator", "Patator",
      "Multi-purpose modular brute-force and credential-testing tool.",
      CREDENTIALS, MODE_REFERENCE, "Authorized credential testing only; build from source.",
      ("patator",)),
    T(58, "crowbar", "crowbar",
      "Brute-forcing tool for SSH, RDP, VNC and SMB.",
      CREDENTIALS, MODE_REFERENCE, "Authorized credential testing only; build from source.",
      ("crowbar",)),
    T(59, "lazagne", "LaZagne",
      "Extracts stored passwords from browsers, mail clients and local applications.",
      CREDENTIALS, MODE_REFERENCE, "Authorized host audit only; credential-theft tool.",
      ("lazagne",)),
    T(60, "rubeus", "Rubeus",
      "C# toolset for interacting with and abusing Kerberos on Windows.",
      CREDENTIALS, MODE_REFERENCE, "Authorized lab only; build from GhostPack/Rubeus.",
      ("rubeus",)),
)

# ---------------------------------------------------------------------------
# 61-75: Network Analysis, Sniffing & Lateral Movement
# ---------------------------------------------------------------------------
_NETWORK: tuple[ArsenalTool, ...] = (
    T(61, "wireshark", "Wireshark",
      "Graphical network protocol analyzer for packet capture and inspection.",
      NETWORK, MODE_DETECT, "winget install WiresharkFoundation.Wireshark",
      ("wireshark",)),
    T(62, "tshark", "Tshark",
      "Command-line packet analyzer companion to Wireshark.",
      NETWORK, MODE_DETECT, "Included with Wireshark.", ("tshark",)),
    T(63, "tcpdump", "tcpdump",
      "Command-line packet sniffer for capturing network traffic.",
      NETWORK, MODE_DETECT, "apt install tcpdump / use Npcap on Windows.",
      ("tcpdump", "windump")),
    T(64, "bettercap", "Bettercap",
      "Network monitoring, MITM and wireless reconnaissance framework.",
      NETWORK, MODE_REFERENCE, "Authorized lab only; project release.",
      ("bettercap",)),
    T(65, "ettercap", "Ettercap",
      "Suite for man-in-the-middle testing on local networks.",
      NETWORK, MODE_REFERENCE, "Authorized lab only; package manager.",
      ("ettercap",)),
    T(66, "mitmproxy", "mitmproxy",
      "Interactive HTTPS proxy for inspecting and modifying traffic.",
      NETWORK, MODE_DETECT, "pip install mitmproxy", ("mitmproxy", "mitmdump")),
    T(67, "netcat", "Netcat (nc)",
      "Versatile networking utility for banners, listeners and connectivity tests.",
      NETWORK, MODE_DETECT, "Install Nmap/Ncat or netcat.", ("nc", "ncat")),
    T(68, "socat", "Socat",
      "Relay for bidirectional data transfers between independent channels.",
      NETWORK, MODE_DETECT, "apt install socat / use your package manager.", ("socat",)),
    T(69, "hping3", "hping3",
      "TCP/IP packet assembler and analyzer for firewall and network testing.",
      NETWORK, MODE_DETECT, "apt install hping3", ("hping3",)),
    T(70, "scapy", "Scapy",
      "Python library for crafting, sniffing and sending network packets.",
      NETWORK, MODE_DETECT, "pip install scapy", ("scapy",)),
    T(71, "impacket", "Impacket",
      "Python classes for Windows network protocols including SMB, MSRPC and Kerberos.",
      NETWORK, MODE_DETECT, "pip install impacket", ("impacket-smbclient", "impacket-secretsdump")),
    T(72, "netexec", "CrackMapExec / NetExec",
      "Post-exploitation and Active Directory network-auditing toolkit.",
      NETWORK, MODE_DETECT, "pip install netexec", ("netexec", "crackmapexec", "cme")),
    T(73, "bloodhound", "BloodHound",
      "Maps Active Directory relationships and attack paths with graph analysis.",
      NETWORK, MODE_DETECT, "Download from SpecterOps.", ("bloodhound", "BloodHound")),
    T(74, "evil-winrm", "Evil-WinRM",
      "WinRM shell for remote administration and authorized post-exploitation.",
      NETWORK, MODE_REFERENCE, "Authorized lab only; project release.",
      ("evil-winrm",)),
    T(75, "chisel", "Chisel",
      "Fast TCP/UDP tunnel over HTTP.",
      NETWORK, MODE_REFERENCE, "Authorized lab only; project release.", ("chisel",)),
)

# ---------------------------------------------------------------------------
# 76-85: Privilege Escalation, Persistence & Evasion
# ---------------------------------------------------------------------------
_PRIVESC: tuple[ArsenalTool, ...] = (
    T(76, "linpeas", "LinPEAS",
      "Linux privilege-escalation auditing script.",
      PRIVESC, MODE_REFERENCE, "Authorized host audit only; PEASS-ng release.",
      ("linpeas.sh", "linpeas")),
    T(77, "winpeas", "WinPEAS",
      "Windows privilege-escalation enumeration script.",
      PRIVESC, MODE_REFERENCE, "Authorized host audit only; PEASS-ng release.",
      ("winpeas.exe", "winpeas")),
    T(78, "lynis", "Lynis",
      "Security auditing tool for Unix and Linux systems.",
      PRIVESC, MODE_DETECT, "apt install lynis / download from CISOfy.", ("lynis",)),
    T(79, "powersploit", "PowerSploit",
      "Collection of PowerShell modules for authorized security assessments.",
      PRIVESC, MODE_REFERENCE, "Authorized lab only; GitHub PowerShellMafia/PowerSploit.",
      ()),
    T(80, "weevely", "Weevely",
      "PHP web shell and post-exploitation utility.",
      PRIVESC, MODE_REFERENCE, "Authorized lab only; project release.", ("weevely",)),
    T(81, "macchanger", "macchanger",
      "Utility for viewing and changing network-interface MAC addresses.",
      PRIVESC, MODE_DETECT, "apt install macchanger", ("macchanger",)),
    T(82, "veil", "Veil",
      "Payload generator designed to test antivirus evasion.",
      PRIVESC, MODE_REFERENCE, "Authorized lab only; Veil-Framework release.",
      ("veil", "veil-evasion")),
    T(83, "shellter", "Shellter",
      "Dynamic shellcode-injection tool for Windows executables.",
      PRIVESC, MODE_REFERENCE, "Authorized lab only; project release.", ("shellter",)),
    T(84, "proxychains", "proxychains",
      "Forces TCP connections through SOCKS4, SOCKS5 or HTTP proxy chains.",
      PRIVESC, MODE_DETECT, "apt install proxychains4",
      ("proxychains4", "proxychains", "proxychains-ng")),
    T(85, "ptunnel", "ptunnel",
      "Tunnels TCP connections over ICMP echo packets.",
      PRIVESC, MODE_DETECT, "apt install ptunnel", ("ptunnel", "ptunnel-ng")),
)

# ---------------------------------------------------------------------------
# 86-92: Wireless, RF & Hardware
# ---------------------------------------------------------------------------
_WIRELESS: tuple[ArsenalTool, ...] = (
    T(86, "aircrack-ng", "Aircrack-ng",
      "Suite for capturing wireless packets and auditing WEP/WPA/WPA2 networks.",
      WIRELESS, MODE_REFERENCE, "Authorized wireless lab only.", ("aircrack-ng",)),
    T(87, "kismet", "Kismet",
      "Wireless detector, sniffer and IDS for Wi-Fi, Bluetooth and RF.",
      WIRELESS, MODE_REFERENCE, "Authorized wireless lab only.", ("kismet",)),
    T(88, "wifite", "Wifite",
      "Automated wireless auditing wrapper around Aircrack-ng, Reaver and Bully.",
      WIRELESS, MODE_REFERENCE, "Authorized wireless lab only.", ("wifite",)),
    T(89, "reaver", "Reaver",
      "WPS PIN brute-forcing tool for wireless access points.",
      WIRELESS, MODE_REFERENCE, "Authorized wireless lab only.", ("reaver",)),
    T(90, "rubber-ducky", "Hak5 USB Rubber Ducky",
      "Keystroke-injection USB device for authorized physical assessments.",
      WIRELESS, MODE_REFERENCE, "Hardware; authorized physical assessment only.", ()),
    T(91, "flipper-zero", "Flipper Zero",
      "Portable multi-tool for sub-GHz RF, RFID, NFC, IR and BadUSB testing.",
      WIRELESS, MODE_REFERENCE, "Hardware; authorized lab only.", ()),
    T(92, "lan-turtle", "Hak5 LAN Turtle / WiFi Pineapple",
      "Covert network and wireless assessment hardware.",
      WIRELESS, MODE_REFERENCE, "Hardware; authorized physical assessment only.", ()),
)

# ---------------------------------------------------------------------------
# 93-100: Reverse Engineering, Forensics & Stress Testing
# ---------------------------------------------------------------------------
_FORENSICS: tuple[ArsenalTool, ...] = (
    T(93, "ghidra", "Ghidra",
      "Open-source software reverse-engineering suite and decompiler.",
      FORENSICS, MODE_DETECT, "Download from NSA/Ghidra.", ("ghidra", "ghidraRun")),
    T(94, "radare2", "Radare2 (r2)",
      "Command-line reverse-engineering framework and binary analysis toolset.",
      FORENSICS, MODE_DETECT, "Download from radare.org or use your package manager.",
      ("r2", "radare2")),
    T(95, "binwalk", "binwalk",
      "Firmware analysis tool for extracting embedded files and code.",
      FORENSICS, MODE_DETECT, "pip install binwalk", ("binwalk",)),
    T(96, "volatility", "Volatility",
      "Memory-forensics framework for analyzing RAM dumps.",
      FORENSICS, MODE_DETECT, "pip install volatility3",
      ("volatility", "volatility3", "vol.py")),
    T(97, "autopsy", "Autopsy / The Sleuth Kit",
      "Digital-forensics platform for disk imaging and file investigation.",
      FORENSICS, MODE_DETECT, "Download Autopsy / apt install sleuthkit",
      ("autopsy", "sleuthkit", "tsk_recover")),
    T(98, "foremost", "Foremost",
      "Console file-recovery tool based on headers, footers and internal structures.",
      FORENSICS, MODE_DETECT, "apt install foremost", ("foremost",)),
    T(99, "yara", "YARA",
      "Pattern-matching tool for identifying and classifying malware samples.",
      FORENSICS, MODE_DETECT, "winget install VirusTotal.YARA / apt install yara",
      ("yara", "yara64")),
    T(100, "slowhttptest", "SlowHTTPTest / Siege",
      "HTTP load and denial-of-service resilience testing tools.",
      FORENSICS, MODE_REFERENCE, "Authorized stress testing only; explicit permission required.",
      ("slowhttptest", "siege")),
)

ARSENAL_TOOLS: tuple[ArsenalTool, ...] = (
    _RECON + _SCANNERS + _EXPLOITATION + _CREDENTIALS
    + _NETWORK + _PRIVESC + _WIRELESS + _FORENSICS
)

_BY_KEY = {tool.key: tool for tool in ARSENAL_TOOLS}


def get_tool(key: str) -> ArsenalTool | None:
    return _BY_KEY.get(key)


def _which(binaries: tuple[str, ...]) -> str:
    for name in binaries:
        path = shutil.which(name)
        if path:
            return path
    return ""


def arsenal_status() -> tuple[dict, ...]:
    """Return every catalogue entry with local installation state."""
    out: list[dict] = []
    for tool in ARSENAL_TOOLS:
        path = _which(tool.binaries)
        out.append({
            **tool.to_dict(),
            "installed": bool(path),
            "path": path,
        })
    return tuple(out)


def arsenal_summary() -> dict:
    status = arsenal_status()
    by_category = {category: 0 for category in CATEGORIES}
    by_mode = {MODE_INTEGRATED: 0, MODE_DETECT: 0, MODE_REFERENCE: 0}
    installed = 0
    for item in status:
        by_category[item["category"]] = by_category.get(item["category"], 0) + 1
        by_mode[item["automation"]] = by_mode.get(item["automation"], 0) + 1
        installed += int(item["installed"])
    return {
        "total": len(status),
        "installed": installed,
        "by_category": by_category,
        "by_mode": by_mode,
    }


def resolve_category(query: str | None) -> str | None:
    """Match a short CLI filter such as recon, scanners, password or forensics."""
    if not query:
        return None
    aliases = {
        "recon": RECON, "enumeration": RECON, "enum": RECON,
        "scanner": SCANNERS, "scanners": SCANNERS, "web": SCANNERS,
        "exploit": EXPLOITATION, "exploitation": EXPLOITATION, "c2": EXPLOITATION,
        "password": CREDENTIALS, "passwords": CREDENTIALS, "creds": CREDENTIALS,
        "credential": CREDENTIALS, "cracking": CREDENTIALS,
        "network": NETWORK, "sniffing": NETWORK, "lateral": NETWORK,
        "privesc": PRIVESC, "persistence": PRIVESC, "evasion": PRIVESC,
        "wireless": WIRELESS, "rf": WIRELESS, "hardware": WIRELESS,
        "forensics": FORENSICS, "reversing": FORENSICS, "re": FORENSICS,
        "stress": FORENSICS,
    }
    q = re.sub(r"[^a-z0-9]+", "", (query or "").lower())
    if q in aliases:
        return aliases[q]
    for category in CATEGORIES:
        compact = re.sub(r"[^a-z0-9]+", "", category.lower())
        if q and (q in compact or compact.startswith(q)):
            return category
    return None


__all__ = [
    "ARSENAL_TOOLS",
    "ArsenalTool",
    "CATEGORIES",
    "MODE_DETECT",
    "MODE_INTEGRATED",
    "MODE_REFERENCE",
    "arsenal_status",
    "arsenal_summary",
    "get_tool",
    "resolve_category",
]
