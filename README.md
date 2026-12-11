### redteam.sh

Tested on Ubuntu 24.04 / 26.04 Desktop (minimal) in VMware Workstation.

Run as your normal user — **not** with `sudo`. The script elevates with `sudo` itself and sets up passwordless sudo early on, so the build runs unattended.

Grabs the latest version of each tool where possible, isolating Python tools in their own environments with **pipx** and **pipenv**. Every step is logged with a `[+]` (ok) or `[-]` (failed) line, so nothing fails silently.

---

#### Usage

```
bash redteam.sh                        # full build, reboots at the end
SKIP_REBOOT=1 bash redteam.sh          # full build, no reboot
GITHUB_TOKEN=ghp_xxx bash redteam.sh   # raise the GitHub API rate limit (no scopes needed)
```

Several heavier / niche tools are **off by default**. Turn one on by setting its flag to `1` (either edit the block at the top of the script, or prefix the run):

```
ENABLE_MALTEGO=1 ENABLE_FIREPROX=1 bash redteam.sh
```

| Variable | Default | Effect |
| --- | --- | --- |
| `SKIP_REBOOT` | `0` | Skip the automatic reboot at the end |
| `GITHUB_TOKEN` / `GH_TOKEN` | *(unset)* | Raise the GitHub API rate limit (60 → 5000/hr). No scopes needed |
| `ENABLE_FIREPROX` | `0` | Install [fireprox](https://github.com/ustayready/fireprox) |
| `ENABLE_BLUEHOUND` | `0` | Install [BlueHound](https://github.com/zeronetworks/BlueHound) |
| `ENABLE_SPRAYINGTOOLKIT` | `0` | Install [SprayingToolkit](https://github.com/byt3bl33d3r/sprayingtoolkit) |
| `ENABLE_FUZZBUNCH` | `0` | Install [FUZZBUNCH](https://github.com/mdiazcl/fuzzbunch-debian) (Wine) |
| `ENABLE_PROXMARK3` | `0` | Build the [Proxmark3](https://github.com/RfidResearchGroup/proxmark3) client |
| `ENABLE_MALTEGO` | `0` | Install [Maltego](https://www.maltego.com/) (prompts for the downloaded `.deb`) |

You can also override `LOG_FILE`, `ERROR_LOG`, `VAULT_FILE` and `OPT` by exporting them before the run.

---

#### What the script does

* Requires **Ubuntu 24.04 or newer** and aborts otherwise.
* Writes a timestamped build log plus an `errors.log`, and prints a `[+]`/`[-]` status line for every install, download and extraction.
* Generates a random password for every service it stands up and stores them in **`~/credentials.txt`** (`chmod 600`) — Metasploit DB, neo4j, BeEF, bettercap UI, pwndrop, Empire, BloodHound CE.
* Installs Python tooling in isolated **pipx** / **pipenv** environments rather than polluting the system Python.
* Pulls the **latest release** of each tool from GitHub (signature/checksum assets are filtered out automatically).
* Builds `.desktop` launchers and dock favourites for the GUI tools, and stays compatible with Ubuntu 26.04 (Ptyxis replaces gnome-terminal, etc.).

---

#### Tools

* [ActiveReign](https://github.com/m8r0wn/activereign)
* [aclpwn.py](https://github.com/fox-it/aclpwn.py)
* [adidnsdump](https://github.com/dirkjanm/adidnsdump)
* [aircrack-ng](https://www.aircrack-ng.org/) · mdk3/mdk4
* [Aquatone](https://github.com/michenriksen/aquatone)
  * [Chromium](https://www.chromium.org/Home)
* [asciinema](https://github.com/asciinema/asciinema)
* [AWS CLI](https://aws.amazon.com/cli/)
* [Azure CLI](https://learn.microsoft.com/cli/azure/)
* [BeEF](https://github.com/beefproject/beef)
* [bettercap](https://github.com/bettercap/bettercap)
* [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound)
  * [BloodHound collectors](https://github.com/BloodHoundAD/bloodhound)
  * [BloodHound.py](https://github.com/dirkjanm/BloodHound.py)
  * [BloodHound Custom Queries](https://github.com/hausec/Bloodhound-Custom-Queries)
* [bopscrk](https://github.com/r3nt0n/bopscrk)
* [bruteforce-salted-openssl](https://github.com/glv2/bruteforce-salted-openssl)
* [Bully](https://github.com/aanarchyy/bully)
* [Burp Suite Professional](https://portswigger.net/burp)
* [Cameradar](https://github.com/Ullaakut/cameradar) *(Docker)*
* [coWPAtty](https://github.com/joswr1ght/cowpatty)
* [Cr3d0v3r](https://github.com/D4Vinci/cr3dov3r)
* [Crackerjack](https://github.com/ctxis/crackerjack)
* [crEAP](https://github.com/p0dalirius/crEAP)
* [Credmap](https://github.com/lightos/credmap)
* [CredSLayer](https://github.com/ShellCode33/CredSLayer)
* [CyberChef](https://github.com/gchq/CyberChef)
* [DBeaver](https://github.com/dbeaver/dbeaver)
* [DeathStar](https://github.com/byt3bl33d3r/deathstar)
* [dirble](https://github.com/nccgroup/dirble)
* [DNScan](https://github.com/rbsec/dnscan)
* [dnsrecon](https://github.com/darkoperator/dnsrecon)
* Docker
  * [Cameradar](https://github.com/Ullaakut/cameradar)
  * [Empire (BC-Security fork)](https://github.com/BC-SECURITY/Empire)
  * [PwnDoc](https://github.com/pwndoc/pwndoc)
  * [Swagger Editor](https://github.com/swagger-api/swagger-editor)
* [draw.io](https://github.com/jgraph/drawio-desktop)
  * [drawio-threatmodeling](https://github.com/michenriksen/drawio-threatmodeling)
* [droopescan](https://github.com/SamJoan/droopescan)
* [dtrx](https://github.com/dtrx-py/dtrx)
* [enumdb](https://github.com/m8r0wn/enumdb)
* [evil-ssdp](https://github.com/initstring/evil-ssdp)
* [evil-winrm](https://github.com/Hackplayers/evil-winrm)
* [fcrackzip](https://github.com/hyc/fcrackzip)
* [feroxbuster](https://github.com/epi052/feroxbuster)
  * [DirBuster lists](https://sourceforge.net/projects/dirbuster/)
* [ffuf](https://github.com/ffuf/ffuf)
* [FileZilla](https://filezilla-project.org/)
* [Fluxion](https://github.com/FluxionNetwork/fluxion)
* [FreeRDP](https://github.com/FreeRDP/FreeRDP)
* [Frogger2 / VLAN hopping](https://github.com/commonexploits/vlan-hopping)
* [fuxploider](https://github.com/almandin/fuxploider)
* [GhostPack (compiled binaries)](https://github.com/r3motecontrol/Ghostpack-CompiledBinaries)
* Go
* [Gobuster](https://github.com/OJ/gobuster)
* [Google Chrome](https://www.google.com/chrome/)
* [Gowitness](https://github.com/sensepost/gowitness)
* [Gufw Firewall](https://github.com/costales/gufw)
  * [ufw-vpn](https://github.com/halfer/ufw-vpn)
* [h8mail](https://github.com/khast3x/h8mail)
* [Hash-Buster](https://github.com/s0md3v/hash-buster)
* [hashcat](https://github.com/hashcat/hashcat)
  * [hashcat-utils](https://github.com/hashcat/hashcat-utils)
* [hcxdumptool](https://github.com/ZerBea/hcxdumptool)
* [hcxtools](https://github.com/ZerBea/hcxtools)
* [iker / ike-scan](https://github.com/royhills/ike-scan)
* [Impacket](https://github.com/fortra/impacket)
* [JackIt](https://github.com/insecurityofthings/jackit)
* [JD-GUI](https://github.com/java-decompiler/jd-gui)
* [John the Ripper](https://github.com/openwall/john)
* [JoomScan](https://github.com/rezasp/joomscan)
* [jsql-injection](https://github.com/ron190/jsql-injection)
* [jsrelease](https://github.com/wantafanta/jsrelease)
* [Kage (Metasploit GUI)](https://github.com/Zerx0r/Kage)
* [Kazam Screencaster](https://launchpad.net/kazam)
* [kerbrute](https://github.com/ropnop/kerbrute)
* [Kismet](https://www.kismetwireless.net/)
* [knockpy](https://github.com/guelfoweb/knock)
* [linkedin2username](https://github.com/initstring/linkedin2username)
* [Linux Exploit Suggester](https://github.com/mzet-/linux-exploit-suggester)
* [Linux Smart Enumeration](https://github.com/diego-treitos/linux-smart-enumeration)
* [Lynis](https://github.com/CISOfy/lynis)
* [macchanger](https://github.com/alobbs/macchanger)
* [MailSniper](https://github.com/dafthack/MailSniper)
* [Merlin](https://github.com/Ne0nd0g/merlin)
* [Metasploit Framework](https://github.com/rapid7/metasploit-framework)
  * [Kage](https://github.com/Zerx0r/Kage)
  * [msf-exploit-loop](https://github.com/actuated/msf-exploit-loop)
* [mimikatz](https://github.com/gentilkiwi/mimikatz)
* [mitm6](https://github.com/dirkjanm/mitm6)
* nala
* [nbtscan](https://manpages.ubuntu.com/manpages/man1/nbtscan.1.html)
* [Nessus](https://www.tenable.com/products/nessus)
* [NetExec](https://github.com/Pennyw0rth/NetExec)
* [nikto](https://github.com/sullo/nikto)
* [nmap](https://nmap.org/)
  * [nmap-parse-output](https://github.com/ernw/nmap-parse-output)
  * [vulners](https://github.com/vulnersCom/nmap-vulners)
  * [vulscan](https://github.com/scipag/vulscan)
* [nmapAutomator](https://github.com/wantafanta/nmapautomator)
* [NTDSAudit](https://github.com/Dionach/NtdsAudit)
* [NTDSDumpEx](https://github.com/zcgonvh/NTDSDumpEx)
* [NTLMRecon](https://github.com/sachinkamath/NTLMRecon)
* [NTLMv1 Multitool](https://github.com/evilmog/ntlmv1-multi)
* [nullinux](https://github.com/m8r0wn/nullinux)
* [Obsidian](https://obsidian.md/)
* [ODAT: Oracle Database Attacking Tool](https://github.com/quentinhardy/odat)
* [OnionShare](https://onionshare.org/)
* [OpenConnect](https://www.infradead.org/openconnect/)
* [openfortivpn](https://github.com/adrienverge/openfortivpn)
* [Patator](https://github.com/lanjelot/patator)
* [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
* [Photon](https://github.com/s0md3v/photon)
* [Postman](https://www.postman.com/)
* [PowerShell](https://github.com/PowerShell/PowerShell)
  * [MailSniper](https://github.com/dafthack/MailSniper)
  * [PowerSploit](https://github.com/PowerShellMafia/PowerSploit)
* [PRET](https://github.com/RUB-NDS/PRET)
* [privexchange](https://github.com/dirkjanm/privexchange)
* [ProjectDiscovery Tool Manager (PDTM)](https://github.com/projectdiscovery/pdtm)
  * [mapcidr](https://github.com/projectdiscovery/mapcidr)
  * [naabu](https://github.com/projectdiscovery/naabu)
  * [nuclei](https://github.com/projectdiscovery/nuclei)
* [proxychains-ng](https://github.com/rofl0r/proxychains-ng)
* [p0wny-shell](https://github.com/flozz/p0wny-shell)
* [pwndb](https://github.com/davidtavarez/pwndb)
* [PwnDoc](https://github.com/pwndoc/pwndoc) *(Docker)*
* [pwndrop](https://github.com/kgretzky/pwndrop)
* [pymeta](https://github.com/m8sec/pymeta)
* [pypykatz](https://github.com/skelsec/pypykatz)
* [rdesktop](https://www.rdesktop.org/)
* [Recon-ng](https://github.com/lanmaster53/recon-ng)
* [recursebuster](https://github.com/C-Sto/recursebuster)
* [Remmina](https://remmina.org/)
* [Responder](https://github.com/lgandx/Responder)
* [roadrecon (ROADtools)](https://github.com/dirkjanm/ROADtools)
* [routersploit](https://github.com/threat9/routersploit)
* [Ruler](https://github.com/sensepost/ruler)
* [Scout Suite](https://github.com/nccgroup/ScoutSuite)
* [searchsploit / Exploit-DB](https://gitlab.com/exploit-database/exploitdb)
* [SecLists](https://github.com/danielmiessler/SecLists)
* [Seth](https://github.com/SySS-Research/Seth)
* [shcheck](https://github.com/santoru/shcheck)
* [Shodan CLI](https://cli.shodan.io/)
* [sippts](https://github.com/Pepelux/sippts)
* [smap](https://github.com/s0md3v/Smap)
* [smbeagle](https://github.com/punk-security/smbeagle)
* [smuggler](https://github.com/defparam/smuggler)
* [snmpwalk](https://manpages.ubuntu.com/manpages/man1/snmpwalk.1.html) · [gpsd](https://gpsd.gitlab.io/gpsd/)
* [spoofcheck](https://github.com/sighook/spoofcheck)
* [Sqlectron](https://github.com/sqlectron/sqlectron-gui)
* [sqlmap](https://github.com/sqlmapproject/sqlmap)
* [sshuttle](https://github.com/sshuttle/sshuttle)
* [SSTImap](https://github.com/vladko312/SSTImap)
* [statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames)
* [Swagger Editor](https://github.com/swagger-api/swagger-editor) *(Docker)*
* [Swagger UI](https://github.com/swagger-api/swagger-ui)
* [Swagger-EZ](https://github.com/RhinoSecurityLabs/swagger-ez)
* [Termshark](https://github.com/gcla/termshark)
* [testssl.sh](https://github.com/testssl/testssl.sh)
* [theHarvester](https://github.com/laramies/theHarvester)
* tmux
* [Torghost](https://github.com/SusmithKrishnan/torghost)
* [unicorn](https://github.com/trustedsec/unicorn)
* [updog](https://github.com/sc0tfree/updog)
* [Usernamer](https://github.com/jseidl/usernamer)
* [VSCodium](https://github.com/VSCodium/vscodium)
* [WebShell](https://github.com/xl7dev/WebShell)
* [Windows Exploit Suggester NG (wesng)](https://github.com/bitsadmin/wesng)
* [wifite2](https://github.com/kimocoder/wifite2)
* [WireGuard](https://www.wireguard.com/)
* [Wireshark](https://www.wireshark.org/)
* [WPScan](https://github.com/wpscanteam/wpscan)
* [XSStrike](https://github.com/s0md3v/XSStrike)

#### Reference material (cloned to `/opt`)

* [HackTricks](https://github.com/carlospolop/hacktricks)
* [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
* [Pentest-everything](https://github.com/The-Viper-One/Pentest-everything)
* [RedTeaming-Tactics-and-Techniques](https://github.com/mantvydasb/RedTeaming-Tactics-and-Techniques)
* [SecLists](https://github.com/danielmiessler/SecLists)

#### Optional tools (disabled unless the matching `ENABLE_*` flag is set)

* [fireprox](https://github.com/ustayready/fireprox) — `ENABLE_FIREPROX`
* [BlueHound](https://github.com/zeronetworks/BlueHound) — `ENABLE_BLUEHOUND`
* [SprayingToolkit](https://github.com/byt3bl33d3r/sprayingtoolkit) — `ENABLE_SPRAYINGTOOLKIT`
* [FUZZBUNCH](https://github.com/mdiazcl/fuzzbunch-debian) — `ENABLE_FUZZBUNCH`
* [Proxmark3](https://github.com/RfidResearchGroup/proxmark3) — `ENABLE_PROXMARK3`
* [Maltego](https://www.maltego.com/) — `ENABLE_MALTEGO`

#### Links

Desktop shortcuts created by the build:

* [GTFOBins - Get The F**k Out Binaries](https://gtfobins.github.io)
* [LOLBAS - Living Off The Land Binaries and Scripts](https://lolbas-project.github.io)