#!/bin/bash
# Provision an Ubuntu 24.04 / 26.04 Desktop virtual machine on VMware Workstation.
#
#   Usage:
#     bash <script>                        # full build, reboots at the end
#     SKIP_REBOOT=1 bash <script>          # full build, no reboot
#     GITHUB_TOKEN=ghp_xxx bash <script>   # raise the GitHub API rate limit (no scopes needed)
#
# Run as your normal user (NOT sudo). Single-file build; every service gets a
# random password stored in ~/credentials.txt (chmod 600).

set -uo pipefail   # no -e: individual steps are tolerated and logged

: "${LOG_FILE:=build-$(date +%Y%m%d-%H%M%S).log}"
: "${ERROR_LOG:=errors.log}"
# Pin both logs to an absolute path now, before any 'cd'. Otherwise err()'s
# 'tee -a "$ERROR_LOG"' re-resolves the relative name against the current dir
# and scatters errors.log into /opt/* as the script cd's around.
case "$LOG_FILE"  in /*) ;; *) LOG_FILE="$PWD/$LOG_FILE";;  esac
case "$ERROR_LOG" in /*) ;; *) ERROR_LOG="$PWD/$ERROR_LOG";; esac
: > "$ERROR_LOG" 2>/dev/null || true   # start each run with a fresh errors.log
: "${VAULT_FILE:=$HOME/credentials.txt}"
: "${OPT:=/opt}"
: "${GITHUB_TOKEN:=${GH_TOKEN:-}}"

# ============ Optional tools (set to 1 to install, 0 to skip) ============
ENABLE_FIREPROX=0
ENABLE_BLUEHOUND=0
ENABLE_SPRAYINGTOOLKIT=0
ENABLE_FUZZBUNCH=0
ENABLE_PROXMARK3=0
ENABLE_MALTEGO=0

UBUNTU_VER="$(lsb_release -rs 2>/dev/null)"
[ -z "$UBUNTU_VER" ] && UBUNTU_VER="$( . /etc/os-release 2>/dev/null && echo "$VERSION_ID" )"
UBUNTU_VER="${UBUNTU_VER:-unknown}"
UBUNTU_CODENAME="$(lsb_release -cs 2>/dev/null)"
[ -z "$UBUNTU_CODENAME" ] && UBUNTU_CODENAME="$( . /etc/os-release 2>/dev/null && echo "$VERSION_CODENAME" )"
UBUNTU_CODENAME="${UBUNTU_CODENAME:-unknown}"
export UBUNTU_VER UBUNTU_CODENAME
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a   # 26.04 ships needrestart, which prompts during apt; 'a' = auto-restart
export GIT_TERMINAL_PROMPT=0   # a moved/private/dead repo fails & logs instead of hanging for a username

_ts()   { date '+%d/%m/%Y %H:%M:%S'; }
# After the global redirect below, stdout/stderr go to the log; fd 3 is the
# terminal. Status lines print to both; command output goes only to the log.
log()   { printf '%s\n' "$*" | tee /dev/fd/3; }
info()  { printf '\033[0;36m[*]\033[0m %s\n' "$*" | tee /dev/fd/3; }
ok()    { printf '\033[0;32m[+]\033[0m %s\n' "$*" | tee /dev/fd/3; }
warn()  { printf '\033[0;33m[!]\033[0m %s\n' "$*" | tee /dev/fd/3; }
err()   { printf '\033[0;31m[-]\033[0m %s\n' "$*" | tee -a "$ERROR_LOG" /dev/fd/3; }

section() {
  log ""
  log "▸ $(_ts) $*"
}

run_logged() {
  local desc="$1"; shift
  if "$@" >>"$LOG_FILE" 2>&1; then
    ok "$desc"
  else
    err "FAILED: $desc  (cmd: $*)"
    return 1
  fi
}

check_app() {
  hash -r 2>/dev/null || true   # forget cached paths so just-installed commands resolve
  # $2 may be a filesystem path (contains "/") or a command name (resolved on PATH)
  if [[ "$2" == */* ]]; then
    [ -e "$2" ] && ok "$1 is installed." || err "$1 is NOT installed (expected: $2)."
  else
    if command -v "$2" >/dev/null 2>&1 \
       || [ -x "/usr/local/bin/$2" ] || [ -x "$HOME/.local/bin/$2" ]; then
      ok "$1 is installed."
    else
      err "$1 is NOT installed (command: $2)."
    fi
  fi
}

require_ubuntu() {
  local id
  id="$(grep '^ID=' /etc/os-release | cut -d= -f2 | tr -d '"')"
  if [ "$id" != "ubuntu" ]; then
    err "Only tested on Ubuntu (found: ${id:-unknown}). Aborting."
    exit 1
  fi
}

require_nonroot() {
  if [ "$EUID" -eq 0 ]; then
    err "Run this as your normal user, not root / sudo. Aborting."
    exit 1
  fi
  if ! sudo -v; then
    err "This user cannot sudo. Aborting."
    exit 1
  fi
}

enable_passwordless_sudo() {
  local f="/etc/sudoers.d/dont-prompt-${USER}-for-password"
  local tmp; tmp="$(mktemp)"
  {
    printf 'Defaults env_keep += "DEBIAN_FRONTEND NEEDRESTART_MODE"\n'
    printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$USER"
  } > "$tmp"
  if sudo visudo -cf "$tmp" >/dev/null 2>&1; then
    sudo install -m 0440 -o root -g root "$tmp" "$f"
    ok "Passwordless sudo enabled for ${USER}."
  else
    err "Refusing to install invalid sudoers file; leaving sudo unchanged."
  fi
  rm -f "$tmp"
}

apt_in() {
  if run_logged "apt: $*" sudo apt-get install -y "$@"; then return 0; fi
  # all-or-nothing batch failed (often one renamed/removed package) -> retry each
  warn "batch failed; retrying packages individually: $*"
  local p
  for p in "$@"; do run_logged "apt: $p" sudo apt-get install -y "$p"; done
}

apt_update() { run_logged "apt update" sudo apt-get update; }

# System-wide pipx via `--global`: shared venvs in /var/lib/pipx, command symlinks
# in /usr/local/bin. The home is on /var/lib (root-owned), NOT /opt: /opt is
# chowned to the normal user, and pipx run as root refuses a shared home whose path
# a non-root account can alter. pipx may create the home mode 0700, so open
# traversal/read after each install to keep the /usr/local/bin symlinks usable.
PIPX_ENV=(env PIPX_GLOBAL_HOME=/var/lib/pipx PIPX_GLOBAL_BIN_DIR=/usr/local/bin)
pipx_in() {
  run_logged "pipx: $1" sudo "${PIPX_ENV[@]}" pipx install --global "$@"
  sudo chmod -R a+rX /var/lib/pipx 2>/dev/null || true
}
pipx_inject() {   # pipx_inject <venv> <pkg...>
  run_logged "pipx inject: $1" sudo "${PIPX_ENV[@]}" pipx inject --global "$@"
  sudo chmod -R a+rX /var/lib/pipx 2>/dev/null || true
}

# pipenv install wrapped in run_logged so a failed dependency build reports [-]
# (a committed repo file would otherwise pass check_app and show a false green)
pipenv_in() { run_logged "pipenv: ${PWD##*/}" pipenv --python python3 --bare install "$@"; }

clone() {
  local url="$1" dest="${2:-${OPT}/$(basename "$1" .git)}"
  if [ -d "$dest/.git" ]; then
    ok "clone exists: $dest"
    return 0
  fi
  run_logged "clone $url" git clone -q --depth 1 "$url" "$dest"
}

dl() {
  local url="$1" dest="$2"; shift 2
  # Guard against an empty URL (e.g. url_latest found no asset): wget -O would
  # otherwise create a 0-byte file that later passes check_app as "installed".
  if [ -z "$url" ]; then
    err "FAILED: download -> $dest  (empty URL — no asset resolved)"
    return 1
  fi
  url="${url/http:\/\//https://}"   # prefer TLS; hosts here all support it
  run_logged "download $url" \
    wget -q --tries=3 --timeout=30 "$@" -O "$dest" "$url"
}

symlink() { sudo ln -sf "$1" "$2"; }

desktop_entry() {
  local path="$1"
  sudo tee "$path" >/dev/null
  sudo chmod 644 "$path"
}

vault_init() {
  {
    echo "# Service credentials"
    echo "# Generated $(_ts) on $(hostname)"
    echo "# This file is chmod 600. Treat it as sensitive; do not commit or share."
    echo "#"
    printf '%-22s %-16s %-28s %s\n' "SERVICE" "USERNAME" "PASSWORD" "NOTES"
  } > "$VAULT_FILE"
  chmod 600 "$VAULT_FILE"
  chown "${USER}:${USER}" "$VAULT_FILE"
  ok "Credentials vault created at $VAULT_FILE (chmod 600)."
}

gen_pass() {
  local len="${1:-20}"
  LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$len"
}

vault_add() {
  local service="$1" user="$2" pass="$3" notes="${4:-}"
  printf '%-22s %-16s %-28s %s\n' "$service" "$user" "$pass" "$notes" >> "$VAULT_FILE"
  ok "Stored credentials for ${service} in vault."
}

url_latest() {
  local json url auth=()
  [ -n "${GITHUB_TOKEN:-}" ] && auth=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  json="$(curl -s "${auth[@]}" -H 'X-GitHub-Api-Version: 2022-11-28' "$1")"
  if echo "$json" | grep -q 'API rate limit exceeded'; then
    err "GitHub API rate limit hit on $1 — set GITHUB_TOKEN to raise it (60->5000/hr)."
  fi
  # Match assets containing $m, but drop detached signatures / checksums
  # (e.g. geckodriver ships foo-linux64.tar.gz AND foo-linux64.tar.gz.asc,
  # both of which 'contains' linux64) and return only the first real asset.
  url="$(echo "$json" | jq -r --arg m "$2" \
        '(if type=="array" then .[0] else . end)
         | .assets[].browser_download_url
         | select(contains($m))
         | select(test("\\.(asc|sig|sha[0-9]+|txt|pem|md5)$") | not)' 2>/dev/null | head -n1)"
  if [ -z "$url" ]; then
    warn "no asset matching '$2' found at $1 (rate limit, pre-release, or renamed asset?)"
  fi
  echo "$url"
}

# Quiet by default: all command output goes to the log; status lines (which
# print via the functions above) still reach the terminal through fd 3.
exec 3>&1
exec >>"$LOG_FILE" 2>&1

section "Preflight checks"
require_ubuntu
require_nonroot
info "Ubuntu ${UBUNTU_VER} (${UBUNTU_CODENAME}), user ${USER}"
info "Most steps log quietly; run 'tail -f ${LOG_FILE}' in another terminal to watch live progress."
if [ -n "${GITHUB_TOKEN:-}" ]; then
  info "GitHub API: authenticated (5000 req/hr)."
else
  warn "GitHub API: anonymous (60 req/hr, shared per IP). ~33 lookups this run;"
  warn "  if downloads fail, re-run with: GITHUB_TOKEN=ghp_xxx $0"
fi
if dpkg --compare-versions "$UBUNTU_VER" lt 24.04; then
  err "This build requires Ubuntu 24.04 or newer (found ${UBUNTU_VER}). Aborting."
  exit 1
fi

enable_passwordless_sudo

sudo tee /usr/local/bin/checksudo >/dev/null <<'EOF'
#!/bin/bash
[[ $EUID -eq 0 ]] && { echo 1; exit 1; }
echo 0
EOF
sudo chmod +x /usr/local/bin/checksudo

sudo mkdir -p "$OPT"
sudo chown -R "${USER}:${USER}" "$OPT"
vault_init

section "OS update + nala"
run_logged "enable universe" sudo add-apt-repository -y universe
run_logged "apt-get update" sudo apt-get update
run_logged "install nala" sudo apt-get install -y nala   # kept as a user convenience; not required
run_logged "full upgrade" sudo apt-get full-upgrade -y

section "Core apt packages"
apt_in lsb-release open-vm-tools open-vm-tools-desktop net-tools git tmux whois ipcalc \
       plocate curl rename python3-pip libcanberra-gtk3-module jq libfuse2t64 \
       symlinks gnome-shell-extension-manager libnotify-bin
apt_in python-is-python3
apt_in ruby-dev ruby-bundler          # beef & wpscan
apt_in chrome-gnome-shell             # firefox gnome extensions prereq

section "pipx"
# Ubuntu's apt pipx (24.04 ships 1.4.x) is too old for `--global`, so install the
# latest pipx from PyPI. The shared home lives at /var/lib/pipx (root-owned), not
# under /opt (which is chowned to the user): pipx run as root refuses a home whose
# path a non-root account can alter. Create it root-owned 0755.
apt_in python3-venv
run_logged "pip: pipx (latest from PyPI)" sudo python3 -m pip install --break-system-packages --upgrade pipx
sudo install -d -o root -g root -m 755 /var/lib/pipx

section "pipenv (for pipenv-based tools)"
pipx_in pipenv

section "tmux config"
printf 'set -g default-terminal "screen-256color"\n' > "$HOME/.tmux.conf"
chown "${USER}:${USER}" "$HOME/.tmux.conf"
ok "tmux configured"

section "Firewall (gufw + ufw-vpn helper)"
apt_in gufw
run_logged "ufw disable" sudo ufw disable
clone 'https://github.com/halfer/ufw-vpn' "${OPT}/ufw-vpn"

# ---------- BASE UTILS ----------

section "Installing macchanger"
apt_in macchanger

section "Installing pip modules"

pipx_in pypykatz # https://github.com/skelsec/pypykatz
pipx_in shodan # https://github.com/achillean/shodan-python
pipx_in droopescan # https://github.com/droope/droopescan/
pipx_in h8mail # https://github.com/khast3x/h8mail
pipx_in wesng # https://github.com/bitsadmin/wesng
pipx_in deathstar-empire
pipx_in mitm6 # https://github.com/fox-it/mitm6/
pipx_in impacket # https://github.com/SecureAuthCorp/impacket - https://www.secureauth.com/labs/open-source-tools/impacket
pipx_in activereign # https://github.com/m8r0wn/activereign
pipx_inject activereign impacket
pipx_in adidnsdump # https://github.com/dirkjanm/adidnsdump
pipx_in aclpwn # https://github.com/fox-it/aclpwn.py
pipx_inject aclpwn neo4j-driver
pipx_in roadrecon # https://github.com/dirkjanm/roadtools
pipx_inject roadrecon neo4j-driver
pipx_in credslayer # https://github.com/ShellCode33/credslayer
pipx_in git+https://github.com/m8sec/pymeta # https://github.com/m8sec/pymeta/
pipx_in updog # https://github.com/sc0tfree/updog

section "Installing dtrx"
pipx_in dtrx

section "Installing asciinema (terminal session recorder)"
pipx_in asciinema

# ---------- TOOLCHAINS ----------

section "Installing powershell"
sudo apt-get install -y wget apt-transport-https software-properties-common
run_logged "download packages-microsoft-prod.deb" wget -q "https://packages.microsoft.com/config/ubuntu/$(lsb_release -rs)/packages-microsoft-prod.deb"
sudo dpkg -i packages-microsoft-prod.deb
sudo apt-get update
apt_in powershell
sudo rm 'packages-microsoft-prod.deb'

mkdir /opt/scripts/
dl 'https://gist.githubusercontent.com/wantafanta/995b1f5d4a5ef3b7aca9026a5249ec07/raw/e7a9eb9e8ae7a6f726b600927f4fa4dc9ef8256f/Invoke-TrimarcADChecks.ps1' '/opt/scripts/Invoke-TrimarcADChecks.ps1'
check_app 'powershell' 'pwsh'

section "Installing Docker"
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /usr/share/keyrings/docker-archive-keyring.gpg
sudo chmod a+r /usr/share/keyrings/docker-archive-keyring.gpg   # gpg -o creates 0600; apt's gpgv must read it
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/docker-archive-keyring.gpg] https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
{ sudo apt-get update || true; }
if apt-cache policy docker-ce 2>/dev/null | grep -qE 'Candidate: [0-9]'; then
  apt_in docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin
else
  warn "Docker CE has no candidate for $(lsb_release -cs); falling back to Ubuntu docker.io."
  apt_in docker.io docker-compose-v2 docker-buildx
fi
check_app 'docker' 'docker'

section "Installing Google Chrome (Stable)"
curl -fsSL 'https://dl.google.com/linux/linux_signing_key.pub' | sudo gpg --dearmor -o /usr/share/keyrings/google-chrome-keyring.gpg
sudo chmod a+r /usr/share/keyrings/google-chrome-keyring.gpg
echo 'deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome-keyring.gpg] https://dl.google.com/linux/chrome/deb/ stable main' | sudo tee /etc/apt/sources.list.d/google-chrome.list
sudo apt-get update
apt_in google-chrome-stable
check_app 'google-chrome' 'google-chrome'

section "Installing wine"
apt_in wine winbind winetricks xdotool
if dpkg --compare-versions "$UBUNTU_VER" lt 26.04; then
  sudo dpkg --add-architecture i386 && { sudo apt-get update || true; } && apt_in wine32
  bash -c 'WINEARCH=win32 wine wineboot'
else
  info "Ubuntu ${UBUNTU_VER}: skipping wine32/i386 (wow64 build; WINEARCH=win32 unsupported); 64-bit wineboot only."
  bash -c 'wine wineboot' || true
fi
check_app 'wine' 'wine'

section "Installing golang"
GO_ARCH="$(dpkg --print-architecture)"          # amd64 / arm64
case "$GO_ARCH" in amd64|arm64) ;; *) GO_ARCH=amd64 ;; esac
GO_VER="$(curl -fsSL 'https://go.dev/dl/?mode=json' | jq -r '.[0].version')"  # e.g. go1.23.3
if [ -n "$GO_VER" ] && [ "$GO_VER" != "null" ]; then
  dl "https://go.dev/dl/${GO_VER}.linux-${GO_ARCH}.tar.gz" /tmp/go.tar.gz
  sudo rm -rf /usr/local/go                      # clean reinstall (idempotent)
  run_logged "extract go" sudo tar -C /usr/local -xzf /tmp/go.tar.gz
  rm -f /tmp/go.tar.gz
  ok "Installed ${GO_VER} (${GO_ARCH})"
else
  err "Could not determine latest Go version; skipping Go install."
fi

sudo tee /etc/profile.d/golang.sh >/dev/null <<'EOF'
export GOROOT=/usr/local/go
export GOPATH="$HOME/go"
export GOBIN="$GOPATH/bin"
export PATH="$PATH:$GOROOT/bin:$GOBIN"
EOF
sudo chmod 644 /etc/profile.d/golang.sh

export GOROOT=/usr/local/go
export GOPATH="$HOME/go"
export GOBIN="${GOPATH}/bin"
export PATH="${PATH}:${GOROOT}/bin:${GOBIN}"
mkdir -p "$GOBIN"
check_app 'go' '/usr/local/go/bin/go'

# ---------- REPOS ----------

section "Cloning repositories"
cd /opt/
clone 'https://github.com/aanarchyy/bully'
clone 'https://github.com/ZerBea/hcxtools'
clone 'https://github.com/ZerBea/hcxdumptool'
clone 'https://github.com/actuated/msf-exploit-loop'
clone 'https://github.com/beefproject/beef'
[ "$ENABLE_SPRAYINGTOOLKIT" = 1 ] && clone 'https://github.com/byt3bl33d3r/sprayingtoolkit'
clone 'https://github.com/cve-search/cve-search'
clone 'https://github.com/D4Vinci/cr3dov3r'
clone 'https://github.com/daddycocoaman/beacongraph'
clone 'https://github.com/dafthack/mailsniper'
clone 'https://github.com/danielmiessler/seclists'
clone 'https://github.com/davidtavarez/pwndb'
clone 'https://github.com/dirkjanm/privexchange' #httpattack.py must be configured
clone 'https://github.com/evilmog/ntlmv1-multi'
clone 'https://github.com/FluxionNetwork/fluxion'
clone 'https://github.com/initstring/evil-ssdp'
clone 'https://github.com/insidetrust/statistically-likely-usernames'
clone 'https://github.com/jseidl/usernamer'
clone 'https://github.com/lanmaster53/recon-ng'
clone 'https://github.com/lgandx/responder'
clone 'https://github.com/lightos/credmap'
clone 'https://github.com/m8r0wn/nullinux'
clone 'https://gitlab.com/exploit-database/exploitdb'
clone 'https://github.com/r3motecontrol/Ghostpack-CompiledBinaries' "${OPT}/ghostpack" #https://github.com/GhostPack
clone 'https://github.com/rezasp/joomscan'
clone 'https://github.com/rbsec/dnscan'
clone 'https://github.com/s0lst1c3/eaphammer'
clone 'https://github.com/s0md3v/hash-buster'
clone 'https://github.com/s0md3v/photon'
clone 'https://github.com/s0md3v/xsstrike'
clone 'https://github.com/trustedsec/unicorn'
[ "$ENABLE_FIREPROX" = 1 ] && clone 'https://github.com/ustayready/fireprox'
clone 'https://github.com/PowerShellMafia/powersploit'
clone 'https://github.com/mzet-/linux-exploit-suggester'
clone 'https://github.com/diego-treitos/linux-smart-enumeration'
clone 'https://github.com/CISOfy/lynis'
mkdir /opt/webshells
clone 'https://github.com/flozz/p0wny-shell' '/opt/webshells/p0wny-shell'
clone 'https://github.com/xl7dev/WebShell' '/opt/webshells/webshell-collection'

bash -c 'echo -e "#!/bin/bash\nclear\nls | xargs -I{} git -C {} pull\nclear\npipx upgrade-all\nclear\nsudo airodump-ng-oui-update\nclear\nclear\nwpscan --update\nclear\nsudo updatedb" > /opt/update.sh'
bash -c 'echo -e "#!/bin/bash\nsudo /usr/bin/vmhgfs-fuse .host:/ /mnt/hgfs/ -o subtype=vmhgfs-fuse,allow_other\nln -sf /mnt/hgfs/* ~/Desktop/\nsymlinks -d ~/Desktop/" > /opt/map-shares.sh'
[ -d ~/.config/autostart/ ] && echo "~/.config/autostart already exists." || mkdir ~/.config/autostart
bash -c 'echo -e "[Desktop Entry]\nType=Application\nExec=/opt/map-shares.sh\nHidden=false\nNoDisplay=false\nX-GNOME-Autostart-enabled=true\nName[en_GB]=map shares\nName=map shares\nComment[en_GB]=\nComment=" > ~/.config/autostart/map-shares.sh.desktop'
sudo chmod +x /opt/*.sh

gsettings set org.gnome.shell.extensions.desktop-icons show-home false
gsettings set org.gnome.shell.extensions.desktop-icons show-trash false
gsettings set org.gnome.desktop.privacy remember-app-usage false
bash -c "echo -e '[Desktop Entry]\nName=Link to LOLBAS\nType=Application\nExec=firefox https://lolbas-project.github.io/\nIcon=firefox\nTerminal=false' > ~/Desktop/LOLBAS.desktop"
bash -c "echo -e '[Desktop Entry]\nName=Link to GTFOBins\nType=Application\nExec=firefox https://gtfobins.github.io/\nIcon=firefox\nTerminal=false' > ~/Desktop/GTFOBins.desktop"
sudo chown -R ${USER}:${USER} "$HOME/Desktop/*.desktop"

bash -c "echo -e 'alias nse=\"locate -r '\''\\.nse$'\''\"' >> $HOME/.bash_aliases"

sudo ln -sf /opt/evil-ssdp/evil_ssdp.py /usr/local/bin/evil-ssdp
sudo ln -sf /opt/nmapautomator/nmapAutomator.sh /usr/local/bin/nmapautomator
sudo ln -sf /opt/responder/Responder.py /usr/local/bin/responder
sudo ln -sf /opt/unicorn/unicorn.py /usr/local/bin/unicorn
sudo sed -i 's/^#!\/usr\/bin\/env python/#!\/usr\/bin\/env python3/g' /opt/usernamer/usernamer.py
sudo ln -sf /opt/usernamer/usernamer.py /usr/local/bin/usernamer

# ---------- REMOTE NET ----------

section "Installing Wireshark"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y wireshark
sudo usermod -aG wireshark ${USER}
check_app 'wireshark' '/usr/bin/wireshark'

hash jq 2>/dev/null || { echo >&2 "something went wrong"; exit 1; } # check jq was installed

section "Installing VPN Clients"
apt_in wireguard
curl -fsSL "https://download.opensuse.org/repositories/home:bluca:openconnect:release/Ubuntu_$(lsb_release -rs)/Release.key" | sudo gpg --dearmor -o /usr/share/keyrings/bluca-openconnect.gpg
sudo chmod a+r /usr/share/keyrings/bluca-openconnect.gpg
echo "deb [signed-by=/usr/share/keyrings/bluca-openconnect.gpg] https://download.opensuse.org/repositories/home:/bluca:/openconnect:/release/Ubuntu_$(lsb_release -rs)/ /" | sudo tee /etc/apt/sources.list.d/home:bluca:openconnect:release.list
{ sudo apt-get update || true; } && apt_in openconnect network-manager-openconnect network-manager-openconnect-gnome
check_app 'openconnect' 'openconnect'
apt_in gcc make pkg-config libssl-dev autoconf automake
clone 'https://github.com/adrienverge/openfortivpn' '/opt/openfortivpn'
cd /opt/openfortivpn/
./autogen.sh && ./configure --prefix=/usr/local --sysconfdir=/etc && make && sudo make install
check_app 'openfortivpn' 'openfortivpn'
command -v openfortivpn >/dev/null && { cd / && sudo rm -rf /opt/openfortivpn; }

section "Installing FileZilla"
apt_in filezilla

section "Installing FreeRDP"
apt_in freerdp3-x11 || sudo apt-get install -y freerdp2-x11
if command -v xfreerdp3 >/dev/null || command -v xfreerdp >/dev/null; then
  ok "freerdp is installed."
else
  err "freerdp is NOT installed (tried freerdp3-x11, freerdp2-x11)."
fi

section "Installing rdesktop"
apt_in rdesktop

section "Installing nmap"
apt_in nmap

run_logged "download https://raw.githubusercontent.com/vulnersCom/nmap-vulners/master/vulners.nse" sudo wget -q 'https://raw.githubusercontent.com/vulnersCom/nmap-vulners/master/vulners.nse' -O '/usr/share/nmap/scripts/vulners.nse'
run_logged "clone vulscan" sudo git clone -q --depth 1 'https://github.com/scipag/vulscan' '/usr/share/nmap/scripts/vulscan'
sudo nmap --script-updatedb
check_app 'nmap' 'nmap'

section "Installing snaps"
sudo timeout 300 snap install onionshare || err "onionshare snap skipped (store timeout/unreachable)"
sudo timeout 300 snap install remmina || err "remmina snap skipped (store timeout/unreachable)" # best version, most maintained
sudo snap connect remmina:audio-record :audio-record
sudo snap connect remmina:avahi-observe :avahi-observe
sudo snap connect remmina:cups-control :cups-control
sudo snap connect remmina:mount-observe :mount-observe
sudo snap connect remmina:password-manager-service :password-manager-service
sudo snap connect remmina:ssh-keys :ssh-keys
sudo snap connect remmina:ssh-public-keys :ssh-public-keys
check_app 'remmina' 'remmina'

section "Installing Torghost"
cd /opt/
apt_in tor
sudo systemctl disable tor.service
clone 'https://github.com/SusmithKrishnan/torghost' /opt/torghost
apt_in python3-stem python3-requests python3-packaging iptables
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/torghost && sudo python3 torghost.py \"\$@\")" > /usr/local/bin/torghost'
sudo chmod +x /usr/local/bin/torghost
check_app 'torghost' 'torghost'

if [ "$ENABLE_FIREPROX" = 1 ]; then
section "Installing fireprox"
cd /opt/fireprox/
pipenv_in -r requirements.txt
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/fireprox && if [ \$(checksudo) = 0 ]; then (pipenv run python3 fire.py \"\$@\");fi)" > /usr/local/bin/fireprox'
sudo chmod +x /usr/local/bin/fireprox
fi

section "Installing NFS Utils"
apt_in nfs-common
check_app 'nfs-common' 'showmount'

section "Installing iker"
curl 'https://raw.githubusercontent.com/Zamanry/iker/master/iker.py' | sudo tee /usr/local/bin/iker.py
sudo chmod +x /usr/local/bin/iker.py
check_app 'iker' '/usr/local/bin/iker.py'

section "Installing sippts"
pipx_in git+https://github.com/Pepelux/sippts
check_app 'sippts' 'sippts'

section "Installing proxychains"
apt_in proxychains4
check_app 'proxychains' 'proxychains4'

section "Installing sshuttle"
apt_in sshuttle

section "Install nmap-parse-output"
sudo apt-get install -y xsltproc libxml2-utils
clone 'https://github.com/ernw/nmap-parse-output' '/opt/nmap-parse-output'
bash -c "echo -e 'source /opt/nmap-parse-output/_nmap-parse-output' >> $HOME/.bashrc"
sudo ln -sf /opt/nmap-parse-output/nmap-parse-output /usr/local/bin/nmap-parse-output
check_app 'nmap-parse-output' '/opt/nmap-parse-output/nmap-parse-output'

section "Installing nmapAutomator"
clone 'https://github.com/wantafanta/nmapautomator' '/opt/nmapautomator'
cd /opt/nmapautomator/
sudo chmod +x nmapAutomator.sh
check_app 'nmapautomator' '/opt/nmapautomator/nmapAutomator.sh'

section "Installing termshark"
apt_in tshark
URL_TERMSHARK=$(url_latest 'https://api.github.com/repos/gcla/termshark/releases/latest' 'linux_x64')
cd /opt/
run_logged "download $URL_TERMSHARK" wget -q "$URL_TERMSHARK"
run_logged "extract termshark" tar xvf termshark*.tar.gz
sudo rm termshark*.tar.gz
mv termshark_*/ termshark/
sudo ln -sf /opt/termshark/termshark /usr/local/bin/termshark
check_app 'termshark' '/opt/termshark/termshark'

section "Installing PRET"
clone 'https://github.com/RUB-NDS/PRET' '/opt/pret'
python3 -m venv /opt/pret/venv
/opt/pret/venv/bin/pip install -q colorama pysnmp
sudo tee /usr/local/bin/pret >/dev/null <<'EOF'
#!/bin/bash
(cd /opt/pret && exec venv/bin/python pret.py "$@")
EOF
sudo chmod +x /usr/local/bin/pret
check_app 'pret' '/opt/pret/pret.py' 

section "Installing frogger2"
clone 'https://github.com/commonexploits/vlan-hopping' '/opt/vlan-hopping'
apt_in yersinia vlan arp-scan screen
sudo chmod +x /opt/vlan-hopping/frogger2.sh
sudo ln -sf /opt/vlan-hopping/frogger2.sh /usr/local/bin/frogger
check_app 'frogger' '/opt/vlan-hopping/frogger2.sh'

section "Installing bettercap"
sudo apt-get install -y libnetfilter-queue-dev libusb-1.0-0-dev libpcap-dev
clone 'https://github.com/bettercap/bettercap' '/opt/bettercap'
cd /opt/bettercap/
go install .
dl 'https://raw.githubusercontent.com/bettercap/media/master/logo.png' '/opt/bettercap/logo.png'
sudo ln -sf "$HOME/go/bin/bettercap" /usr/local/bin/
sudo bettercap -eval "caplets.update; ui.update; q"
sudo bash -c 'echo -e "#!/bin/bash\necho; echo\nnmcli d\necho; echo\nread -p \"Enter the device name: \" int\nclear\nsudo bettercap -iface \$int -eval \"ui on\"" > /usr/local/bin/bettercap-ui' && sudo chmod +x /usr/local/bin/bettercap-ui
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=bettercap\nExec=gnome-terminal --window -- bettercap-ui\nIcon=/opt/bettercap/logo.png\nCategories=Application;\nActions=app1;\n\n[Desktop Action app1]\nName=Web UI\nExec=firefox http://localhost:8080" > /usr/share/applications/bettercap.desktop'
check_app 'bettercap' "/usr/local/bin/bettercap"

# ---------- GUI REPORT ----------

section "Installing Kazam Screencaster"
apt_in kazam

section "Installing VSCodium"
wget -qO - https://gitlab.com/paulcarroty/vscodium-deb-rpm-repo/raw/master/pub.gpg | sudo gpg --dearmor -o /usr/share/keyrings/vscodium-archive-keyring.gpg
sudo chmod a+r /usr/share/keyrings/vscodium-archive-keyring.gpg
echo 'deb [ signed-by=/usr/share/keyrings/vscodium-archive-keyring.gpg ] https://download.vscodium.com/debs vscodium main' | sudo tee /etc/apt/sources.list.d/vscodium.list
{ sudo apt-get update || true; } && apt_in codium
check_app 'vscodium' 'codium'

section "Installing Firefox"
sudo snap remove firefox
dl 'https://download.mozilla.org/?product=firefox-latest-ssl&os=linux64&lang=en-GB' '/opt/firefox.tar.bz2'
cd /opt/
run_logged "extract firefox" tar xf firefox.tar.bz2
rm firefox.tar.bz2
run_logged "download firefox.desktop" sudo wget -q 'https://raw.githubusercontent.com/mozilla/sumo-kb/main/install-firefox-linux/firefox.desktop' -O '/usr/share/applications/firefox.desktop'
sudo sed -i 's/^Exec=firefox %u.*/Exec=\/opt\/firefox\/firefox %u/g' '/usr/share/applications/firefox.desktop'
sudo ln -sf /opt/firefox/firefox /usr/local/bin/firefox
# System-wide policy: applies to every profile (incl. ones created later) and survives
# Firefox self-updates. Status "default" = pre-set, but still changeable in about:config.
sudo mkdir -p /etc/firefox/policies
sudo tee /etc/firefox/policies/policies.json >/dev/null <<'EOF'
{
  "policies": {
    "Preferences": {
      "network.dns.blockDotOnion": { "Value": false, "Status": "default" }
    }
  }
}
EOF
sudo chmod 644 /etc/firefox/policies/policies.json
ok "Firefox policy: network.dns.blockDotOnion = false"
check_app 'firefox' '/opt/firefox/firefox'

section "Installing PwnDoc (docker)"
clone 'https://github.com/pwndoc/pwndoc' '/opt/pwndoc'
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=PwnDoc\nExec=firefox https://localhost:8443\nIcon=/opt/pwndoc/frontend/public/favicon.ico\nCategories=Application;\nActions=app1;app2;\n\n[Desktop Action app1]\nName=Start Server\nExec=bash -c '\''notify-send \"PwnDoc\" \"Starting server...\"; cd /opt/pwndoc && sudo docker compose -f docker-compose.yml -f docker-compose.prod.yml start && notify-send \"PwnDoc\" \"Server started - https://localhost:8443\" || notify-send \"PwnDoc\" \"Start failed\"'\''\n\n[Desktop Action app2]\nName=Stop Server\nExec=bash -c '\''notify-send \"PwnDoc\" \"Stopping server...\"; cd /opt/pwndoc && sudo docker compose -f docker-compose.yml -f docker-compose.prod.yml stop && notify-send \"PwnDoc\" \"Server stopped\" || notify-send \"PwnDoc\" \"Stop failed\"'\''" > /usr/share/applications/pwndoc.desktop'
cd /opt/pwndoc
# The base docker-compose.yml has no images/build/ports — it must be layered
# with a prod file. Use prebuilt ghcr.io images (frontend exposes 8443).
PWNDOC_COMPOSE=(-f docker-compose.yml -f docker-compose.prod.yml)
sudo docker compose "${PWNDOC_COMPOSE[@]}" up -d
# Disable auto-start (compose sets restart: always) by container id, then stop.
sudo docker update --restart no $(sudo docker compose "${PWNDOC_COMPOSE[@]}" ps -aq) 2>/dev/null || true
sudo docker compose "${PWNDOC_COMPOSE[@]}" stop
check_app 'pwndoc' '/opt/pwndoc/docker-compose.yml'

section "Installing DBeaver"
URL_DBEAVER='https://dbeaver.io/files/dbeaver-ce_latest_amd64.deb'
cd /opt/
run_logged "download $URL_DBEAVER" wget -q "$URL_DBEAVER"
sudo apt-get install -y ./dbeaver*.deb
sudo rm dbeaver*.deb
check_app 'dbeaver' '/usr/bin/dbeaver'

section "Installing Sqlectron"
URL_SQLECTRON=$(url_latest 'https://api.github.com/repos/sqlectron/sqlectron/releases/latest' 'amd64')
cd /opt/
run_logged "download $URL_SQLECTRON" wget -q "$URL_SQLECTRON"
sudo apt-get install -y ./sqlectron*.deb
sudo rm sqlectron*.deb
check_app 'sqlectron' '/usr/bin/sqlectron'

section "Installing Postman"
cd /opt/
dl 'https://dl.pstmn.io/download/latest/linux64' '/opt/postman.tar.gz'
run_logged "extract postman" tar xvf postman.tar.gz
sudo rm postman.tar.gz
mv /opt/Postman /opt/postman
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Postman\nExec=/opt/postman/Postman\nIcon=/opt/postman/app/resources/app/assets/icon.png\nCategories=Application;" > /usr/share/applications/postman.desktop'
check_app 'postman' '/opt/postman/Postman'

section "Installing CyberChef"
URL_CYBERCHEF=$(url_latest 'https://api.github.com/repos/gchq/cyberchef/releases/latest' 'CyberChef_')
mkdir /opt/cyberchef/
cd /opt/cyberchef/
run_logged "download $URL_CYBERCHEF" wget -q "$URL_CYBERCHEF"
run_logged "extract cyberchef" unzip -n CyberChef_*
sudo rm CyberChef_*.zip
mv CyberChef*.html CyberChef.html
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=CyberChef\nExec=firefox /opt/cyberchef/CyberChef.html\nIcon=/opt/cyberchef/images/cyberchef-128x128.png\nCategories=Application;" > /usr/share/applications/cyberchef.desktop'
check_app 'cyberchef' '/opt/cyberchef/CyberChef.html'

section "Installing JD-GUI"
URL_JDGUI=$(url_latest 'https://api.github.com/repos/java-decompiler/jd-gui/releases/latest' '.deb')
cd /opt/
run_logged "download $URL_JDGUI" wget -q "$URL_JDGUI"
sudo apt-get install -y ./jd-gui-*.deb
sudo rm jd-gui-*.deb
check_app 'jd-gui' '/opt/jd-gui/jd-gui.jar'

if [ "$ENABLE_MALTEGO" = 1 ]; then
section "Installing Maltego"
maltego_skip=0
trap 'maltego_skip=1' INT
while [ "$maltego_skip" = 0 ] && ! compgen -G "$HOME/Downloads/Maltego*.deb" >/dev/null; do
  {
    echo -e "Maltego installation package not found."
    echo -e "\nDownload the Maltego .deb from: https://www.maltego.com/downloads/"
    echo -e "\nSave it to ~/Downloads/, then press Enter  (Ctrl-C to skip Maltego)."
  } >&3
  read -p "" </dev/tty || maltego_skip=1
done
trap - INT
maltego_deb="$(compgen -G "$HOME/Downloads/Maltego*.deb" | head -n1 || true)"
if [ -n "$maltego_deb" ]; then
  sudo apt-get install -y "$maltego_deb" && sudo rm -f "$maltego_deb"
  check_app 'maltego' 'maltego'
else
  warn "Maltego skipped (no .deb provided)."
fi
fi

section "Installing draw.io"
URL_DRAWIO=$(url_latest 'https://api.github.com/repos/jgraph/drawio-desktop/releases/latest' 'drawio-amd64-')
cd /opt/
run_logged "download $URL_DRAWIO" wget -q "$URL_DRAWIO"
sudo apt-get install -y ./drawio*.deb
sudo rm drawio*.deb
clone 'https://github.com/michenriksen/drawio-threatmodeling' '/opt/drawio-threatmodeling'
check_app 'drawio' 'drawio'

section "Installing Obsidian"
cd /opt/
URL_OBSIDIAN=$(url_latest 'https://api.github.com/repos/obsidianmd/obsidian-releases/releases/latest' '.deb')
dl "$URL_OBSIDIAN" obsidian.deb
sudo apt-get install -y ./obsidian.deb
sudo rm obsidian.deb
check_app 'obsidian' '/opt/Obsidian/obsidian'

section "Installing some "Gitbooks""
mkdir /opt/gitbook/
clone 'https://github.com/carlospolop/hacktricks' '/opt/gitbook/hacktricks'
clone 'https://github.com/swisskyrepo/PayloadsAllTheThings' '/opt/gitbook/payloadsallthethings'
clone 'https://github.com/The-Viper-One/Pentest-everything' '/opt/gitbook/pentest-everything'
clone 'https://github.com/mantvydasb/RedTeaming-Tactics-and-Techniques' '/opt/gitbook/redteaming-tactics-and-techniques'

# ---------- FRAMEWORKS ----------

section "Installing Metasploit"
apt_in postgresql
cd /opt/
curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > msfinstall && sudo chmod 755 msfinstall && sudo ./msfinstall </dev/null
sudo rm msfinstall
# 26.04's gpgv needs the repo keyring world-readable; msfinstall leaves it root-only, so the
# repo is treated as unsigned and metasploit-framework can't be located. Fix perms + install.
sudo chmod a+r /usr/share/keyrings/metasploit-framework.gpg 2>/dev/null || true
apt_in metasploit-framework   # cheap no-op if msfinstall already installed it; no full repo re-scan
run_logged "download metasploit logo" sudo wget -q 'https://raw.githubusercontent.com/rapid7/metasploit-framework/master/lib/msf/core/web_services/public/favicon.ico' -O '/opt/metasploit-framework/logo.ico'
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Metasploit Framework\nExec=gnome-terminal --window -- sudo msfconsole\nIcon=/opt/metasploit-framework/logo.ico\nCategories=Application;\nActions=app1;\n\n[Desktop Action app1]\nName=Web UI\nExec=kage" > /usr/share/applications/metasploit-framework.desktop'
sudo cp /opt/metasploit-framework/embedded/framework/config/database.yml.example /opt/metasploit-framework/embedded/framework/config/database.yml
mkdir "$HOME/.msf4" && touch "$HOME/.msf4/initial_setup_complete"
check_app 'metasploit' 'msfconsole'

section "Installing Kage (Metasploit GUI)"
apt_in libdbus-glib-1-2   # Kage AppImage runtime dep (libdbus-glib-1.so.2)
cd /opt/
URL_KAGE=$(url_latest 'https://api.github.com/repos/Zerx0r/Kage/releases/latest' '.AppImage')
mkdir /opt/kage
dl "$URL_KAGE" '/opt/kage/kage.AppImage'
sudo chmod +x /opt/kage/kage.AppImage
sudo ln -sf /opt/kage/kage.AppImage /usr/local/bin/kage
dl 'https://raw.githubusercontent.com/Zerx0r/Kage/master/static/kage-logo.svg' '/opt/kage/icon.svg'
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Kage\nExec=kage\nIcon=/opt/kage/icon.svg\nCategories=Application;" > /usr/share/applications/kage.desktop'
mkdir "$HOME/.local/share/appimagekit/" && touch "$HOME/.local/share/appimagekit/no_desktopintegration"
check_app 'kage' '/opt/kage/kage.AppImage'

section "Installing searchsploit"
sed 's|path_array+=(.*)|path_array+=("/opt/exploitdb")|g' /opt/exploitdb/.searchsploit_rc > "$HOME/.searchsploit_rc"
sudo ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit
check_app 'searchsploit' '/opt/exploitdb/searchsploit'

section "Installing routersploit"
pipx_in git+https://github.com/threat9/routersploit
pipx_inject routersploit 'setuptools<81' telnetlib3   # pkg_resources (setuptools<81) + telnetlib3 (telnetlib removed from stdlib in py3.13)
sudo ln -sf /usr/local/bin/rsf.py /usr/local/bin/rsf   # pipx exposes it as rsf.py; provide the expected 'rsf'
check_app 'routersploit' 'rsf'

section "Installing Merlin"
URL_MERLIN=$(url_latest 'https://api.github.com/repos/Ne0nd0g/merlin/releases/latest' 'merlinServer-Linux-x64')
apt_in p7zip-full
mkdir /opt/merlin
cd /opt/merlin/
run_logged "download $URL_MERLIN" wget -q "$URL_MERLIN"
run_logged "extract merlin" 7z -aos x merlinServer*.7z -p'merlin'
sudo rm merlinServer-Linux-x64*.7z
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/merlin && sudo ./merlinServer-Linux-x64 \"\$@\")" > /usr/local/bin/merlin'
sudo chmod +x /usr/local/bin/merlin
sudo bash -c 'echo -e "#!/bin/bash\n(openssl req -x509 -newkey rsa:2048 -keyout /opt/merlin/data/x509/server.enc.key -out /opt/merlin/data/x509/server.crt -passout pass:merlin && openssl rsa -in /opt/merlin/data/x509/server.enc.key -out /opt/merlin/data/x509/server.key -passin pass:merlin \"\$@\")" > /usr/local/bin/merlin-cert'
sudo chmod +x /usr/local/bin/merlin-cert
dl 'https://raw.githubusercontent.com/Ne0nd0g/merlin/main/docs/images/merlin.png' '/opt/merlin/logo.png'
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Merlin\nExec=gnome-terminal --window -- merlin\nIcon=/opt/merlin/logo.png\nCategories=Application;\nActions=app1;\n\n[Desktop Action app1]\nName=Generate Certificate\nExec=gnome-terminal --window -- merlin-cert" > /usr/share/applications/merlin.desktop'
check_app 'merlin' '/opt/merlin/merlinServer-Linux-x64'

section "Installing BloodHound"
clone 'https://github.com/BloodHoundAD/bloodhound' '/opt/bloodhound' # collectors
clone 'https://github.com/SpecterOps/BloodHound' '/opt/bloodhound-ce'
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=BloodHound Community Edition\nExec=firefox http://localhost:8080/ui/login\nIcon=/opt/bloodhound/src/img/icon.ico\nCategories=Application;\nActions=app1;app2;\n\n[Desktop Action app1]\nName=Start Server\nExec=bash -c '\''notify-send \"BloodHound CE\" \"Starting server...\"; cd /opt/bloodhound-ce/examples/docker-compose && sudo docker compose start && notify-send \"BloodHound CE\" \"Server started - http://localhost:8080/ui/login\" || notify-send \"BloodHound CE\" \"Start failed\"'\''\n\n[Desktop Action app2]\nName=Stop Server\nExec=bash -c '\''notify-send \"BloodHound CE\" \"Stopping server...\"; cd /opt/bloodhound-ce/examples/docker-compose && sudo docker compose stop && notify-send \"BloodHound CE\" \"Server stopped\" || notify-send \"BloodHound CE\" \"Stop failed\"'\''" > /usr/share/applications/bloodhound-ce.desktop'
cd /opt/bloodhound-ce/examples/docker-compose
sudo docker compose up -d
sleep 20                 # let it initialise + log the initial admin password
sudo docker compose stop # bring it down post-install; containers persist for Start button + log scrape
check_app 'bloodhound-ce' '/opt/bloodhound-ce/examples/docker-compose/docker-compose.yml'

if [ "$ENABLE_BLUEHOUND" = 1 ]; then
section "Installing BlueHound"
URL_BLUEHOUND=$(url_latest 'https://api.github.com/repos/zeronetworks/BlueHound/releases/latest' 'linux-x64')
cd /opt/
run_logged "download $URL_BLUEHOUND" wget -q "$URL_BLUEHOUND"
run_logged "extract bluehound" tar xvf BlueHound*.tar.gz
sudo rm BlueHound*.tar.gz
mv BlueHound-*/ bluehound-bin/
sudo chmod +x /opt/bluehound-bin/BlueHound
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=BlueHound\nExec=\"/opt/bluehound-bin/BlueHound\"\nIcon=/opt/bluehound-bin/resources/app/dist/favicon.ico\nCategories=Application;" > /usr/share/applications/bluehound.desktop'
check_app 'bluehound' '/opt/bluehound-bin/BlueHound'
fi

section "Installing BloodHound Custom Queries"
mkdir "$HOME/.config/bloodhound"
dl 'https://raw.githubusercontent.com/hausec/Bloodhound-Custom-Queries/master/customqueries.json' "$HOME/.config/bloodhound/customqueries.json"

section "Installing bloodhound.py"
pipx_in bloodhound
check_app 'bloodhound-python' 'bloodhound-python'

section "Installing Empire (docker)"
sudo docker pull bcsecurity/empire:latest
mkdir /opt/empire
dl 'https://raw.githubusercontent.com/BC-SECURITY/Empire/master/empire/server/data/misc/apptemplateResources/icon/stormtrooper.icns' '/opt/empire/stormtrooper.icns'
apt_in python3-pil   # GNOME can't render .icns, so convert Empire's icon to PNG (largest layer)
python3 -c "from PIL import Image; Image.open('/opt/empire/stormtrooper.icns').save('/opt/empire/stormtrooper.png')"
sudo bash -c 'echo -e "#!/bin/bash\n(sudo docker run -it -p 1337:1337 -p 5000:5000 bcsecurity/empire:latest \"\$@\")" > /usr/local/bin/empire' && sudo chmod +x /usr/local/bin/empire
sudo bash -c 'echo -e "#!/bin/bash\necho; echo\nsudo docker container ls\necho; echo\nread -p \"Enter the container id: \" int\nclear\nsudo docker exec -it \$int ./ps-empire client" > /usr/local/bin/empire-client' && sudo chmod +x /usr/local/bin/empire-client
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Empire\nExec=gnome-terminal --window -- empire-client\nIcon=/opt/empire/stormtrooper.png\nCategories=Application;\nActions=app1;app2;app3;\n\n[Desktop Action app1]\nName=Start Team Server\nExec=gnome-terminal --window -- empire\n[Desktop Action app2]\nName=Web UI\nExec=firefox http://localhost:1337/index.html\n[Desktop Action app3]\nName=DeathStar\nExec=gnome-terminal --window -- bash -c '\''read -p \"Enter REST API username: \" user && read -p \"Enter REST API password: \" pass && deathstar -u \$user -p \$pass && read -p \"Press Enter to close.\" </dev/tty'\''" > /usr/share/applications/empire.desktop'
check_app 'empire' '/usr/local/bin/empire'

# ---------- CLOUD ----------

section "Installing Scout Suite"
pipx_in scoutsuite
check_app 'scoutsuite' 'scout'

section "Installing Azure CLI"
curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash # https://docs.microsoft.com/en-us/cli/azure/install-azure-cli-linux
check_app 'azure-cli' 'az'

section "Installing AWS CLI"
cd /opt/
dl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" awscliv2.zip # https://docs.aws.amazon.com/cli/latest/userguide/install-cliv2-linux.html
run_logged "extract aws-cli" unzip -n awscliv2.zip
sudo ./aws/install
sudo chmod -R a+rX /usr/local/aws-cli   # root-installed tree is otherwise unreadable to the user, so plain 'aws' fails
sudo rm -rf awscliv2.zip aws
check_app 'aws-cli' 'aws'

# ---------- RECON ----------

section "Installing DNScan"
cd /opt/dnscan/
pipenv_in
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/dnscan/ && if [ \$(checksudo) = 0 ]; then (pipenv run python3 dnscan.py \"\$@\");fi)" > /usr/local/bin/dnscan'
sudo chmod +x /usr/local/bin/dnscan

section "Installing knockpy"
pipx_in knock-subdomains
check_app 'knockpy' 'knockpy'

section "Installing JackIt"
clone 'https://github.com/insecurityofthings/jackit' '/opt/jackit'
python3 -m venv /opt/jackit/venv
/opt/jackit/venv/bin/pip install -q /opt/jackit
sudo tee /usr/local/bin/jackit >/dev/null <<'EOF'
#!/bin/bash
(cd /opt/jackit && exec venv/bin/jackit "$@")
EOF
sudo chmod +x /usr/local/bin/jackit
check_app 'jackit' '/opt/jackit/setup.py'

section "Installing spoofcheck"
clone 'https://github.com/sighook/spoofcheck' '/opt/spoofcheck'
python3 -m venv /opt/spoofcheck/venv
/opt/spoofcheck/venv/bin/pip install -q -r /opt/spoofcheck/requirements.txt
sudo tee /usr/local/bin/spoofcheck >/dev/null <<'EOF'
#!/bin/bash
(cd /opt/spoofcheck && exec venv/bin/python spoofcheck.py "$@")
EOF
sudo chmod +x /usr/local/bin/spoofcheck
check_app 'spoofcheck' '/opt/spoofcheck/spoofcheck.py' 

section "Installing Cameradar (docker)"
sudo docker pull ullaakut/cameradar
mkdir /opt/cameradar
dl 'https://raw.githubusercontent.com/Ullaakut/cameradar/master/images/Cameradar.png' '/opt/cameradar/icon.png'
sudo bash -c 'echo -e "#!/bin/bash\n(sudo docker run ullaakut/cameradar \"\$@\")" > /usr/local/bin/cameradar' && sudo chmod +x /usr/local/bin/cameradar
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Cameradar\nExec=gnome-terminal -- bash -c \"cameradar -h;$SHELL\"\nIcon=/opt/cameradar/icon.png\nCategories=Application;" > /usr/share/applications/cameradar.desktop'
check_app 'cameradar' '/usr/local/bin/cameradar'

section "Installing credmap"
cd /opt/credmap/
sudo chmod +x credmap.py
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/credmap/ && python credmap.py \"\$@\")" > /usr/local/bin/credmap'
sudo chmod +x /usr/local/bin/credmap
check_app 'credmap' '/opt/credmap/credmap.py'

section "Installing gowitness"
URL_GOWITNESS=$(url_latest 'https://api.github.com/repos/sensepost/gowitness/releases/latest' 'linux-amd64')
mkdir /opt/gowitness
cd /opt/gowitness
dl "$URL_GOWITNESS" gowitness-linux-amd64
sudo chmod +x gowitness-linux-amd64
sudo ln -sf /opt/gowitness/gowitness-linux-amd64 /usr/local/bin/gowitness
check_app 'gowitness' '/opt/gowitness/gowitness-linux-amd64'

section "Installing aquatone"
URL_AQUATONE=$(url_latest 'https://api.github.com/repos/michenriksen/aquatone/releases/latest' 'linux_amd64')
mkdir /opt/aquatone
cd /opt/aquatone
run_logged "download $URL_AQUATONE" wget -q "$URL_AQUATONE"
run_logged "extract aquatone" unzip -n aquatone*.zip
sudo rm aquatone*.zip
sudo chmod +x aquatone
sudo ln -sf /opt/aquatone/aquatone /usr/local/bin/aquatone
check_app 'aquatone' '/opt/aquatone/aquatone'

section "Installing nullinux"
cd /opt/nullinux/
apt_in smbclient
sudo bash setup.sh
check_app 'nullinux' '/usr/local/bin/nullinux'

section "Installing enumdb"
apt_in default-libmysqlclient-dev pkg-config   # enumdb's mysqlclient dep needs MySQL/MariaDB client headers + pkg-config to build
pipx_in git+https://github.com/m8r0wn/enumdb
check_app 'enumdb' 'enumdb'

section "Installing dnsrecon"
pipx_in dnsrecon

section "Installing snmpwalk"
apt_in snmp snmp-mibs-downloader
check_app 'snmpwalk' 'snmpwalk'

section "Installing nbtscan"
apt_in nbtscan

section "Installing NTLMRecon"
pipx_in ntlmrecon

section "Installing Nessus"
trap '' INT
URL_NESSUS=$(curl -s 'https://www.tenable.com/downloads/api/v2/pages/nessus' | jq -r '.releases | .latest | .[][] | select(.os | contains("Linux")) | select(.file | contains("ubuntu"))' | jq -r 'select(.file | contains("amd64"))' | jq -r ".file_url")
cd /opt/
run_logged "download $URL_NESSUS" curl -O -J -L "$URL_NESSUS"
mv Nessus*.deb ~/Downloads/
while ! compgen -G "$HOME/Downloads/Nessus*.deb" >/dev/null #wait for the .deb (handles 0, 1, or many matches)
do
  {
    echo -e "Nessus installation package not found."
    echo -e "\nDownload \`Nessus-*-ubuntu*_amd64.deb\` from: https://www.tenable.com/downloads/nessus"
    echo -e "\nSave this to ~/Downloads/"
    echo -e "\nPress Enter to continue."
  } >&3
  read -p "" </dev/tty
done
nessus_deb="$(compgen -G "$HOME/Downloads/Nessus*.deb" | head -n1)"

if [ -n "$nessus_deb" ] #nessus installation package found
then
  sudo dpkg -i "$nessus_deb" && sudo rm -f "$nessus_deb"
  sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Nessus\nExec=firefox https://localhost:8834\nIcon=/opt/nessus/var/nessus/www/favicon.ico\nCategories=Application;\nActions=app1;app2;app3;\n\n[Desktop Action app1]\nName=Update\nExec=gnome-terminal --window -- bash -c '\''sudo /opt/nessus/sbin/nessuscli update --all && read -p \"Press Enter to close.\" </dev/tty'\''\n\n[Desktop Action app2]\nName=Start Server\nExec=bash -c '\''notify-send \"Nessus\" \"Starting nessusd...\"; sudo systemctl start nessusd && notify-send \"Nessus\" \"Server started - https://localhost:8834\" || notify-send \"Nessus\" \"Start failed\"'\''\n\n[Desktop Action app3]\nName=Stop Server\nExec=bash -c '\''notify-send \"Nessus\" \"Stopping nessusd...\"; sudo systemctl stop nessusd && notify-send \"Nessus\" \"Server stopped\" || notify-send \"Nessus\" \"Stop failed\"'\''" > /usr/share/applications/nessus.desktop'
  # Don't auto-start Nessus on boot; it's controlled via the launcher's Start/Stop Server actions.
  sudo systemctl disable --now nessusd 2>/dev/null || true
fi
trap - INT
dl 'https://gist.githubusercontent.com/wantafanta/0d31a15974b41862b1fcbcb804c571be/raw/fd0b4cd4feff5f2eaed55a34db4e1f3be9e60fac/nessus-merge.py' '/opt/nessus-merge.py' -U firefox
check_app 'nessus' '/opt/nessus/sbin/nessuscli'

section "Installing smbeagle"
URL_SMBEAGLE=$(url_latest 'https://api.github.com/repos/punk-security/smbeagle/releases/latest' 'linux_amd64')
mkdir /opt/smbeagle
cd /opt/smbeagle/
run_logged "download $URL_SMBEAGLE" wget -q "$URL_SMBEAGLE"
run_logged "extract smbeagle" unzip -n *.zip
sudo rm *.zip
sudo ln -sf /opt/smbeagle/SMBeagle /usr/local/bin/smbeagle
check_app 'smbeagle' '/opt/smbeagle/SMBeagle'

section "Installing Cr3d0v3r"
cd /opt/cr3dov3r/
pipenv_in
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/cr3dov3r && if [ \$(checksudo) = 0 ]; then (pipenv run python3 Cr3d0v3r.py \"\$@\");fi)" > /usr/local/bin/credover'
sudo chmod +x /usr/local/bin/credover

section "Installing linkedin2username (LinkedInt successor)"
clone 'https://github.com/initstring/linkedin2username' '/opt/linkedin2username'
python3 -m venv /opt/linkedin2username/venv
/opt/linkedin2username/venv/bin/pip install -q -r /opt/linkedin2username/requirements.txt
sudo tee /usr/local/bin/linkedin2username >/dev/null <<'EOF'
#!/bin/bash
(cd /opt/linkedin2username && exec venv/bin/python linkedin2username.py "$@")
EOF
sudo chmod +x /usr/local/bin/linkedin2username
check_app 'linkedin2username' '/opt/linkedin2username/linkedin2username.py' 

section "Installing pwndb"
cd /opt/pwndb/
pipenv_in -r requirements.txt
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/pwndb && if [ \$(checksudo) = 0 ]; then (pipenv run python3 pwndb.py \"\$@\");fi)" > /usr/local/bin/pwndb'
sudo chmod +x /usr/local/bin/pwndb

section "Installing theHarvester"
pipx_in --python 3.14 --fetch-python=missing git+https://github.com/laramies/theHarvester   # main needs py>=3.14; pin 3.14 (cp314 wheels) and fetch it on 24.04 (py3.12)
check_app 'theHarvester' 'theHarvester'

section "Installing Photon"
cd /opt/photon/
pipenv_in -r requirements.txt
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/photon && if [ \$(checksudo) = 0 ]; then (pipenv run python3 photon.py \"\$@\");fi)" > /usr/local/bin/photon'
sudo chmod +x /usr/local/bin/photon

section "Installing Recon-ng"
cd /opt/recon-ng/
pipenv_in -r REQUIREMENTS
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/recon-ng/ && if [ \$(checksudo) = 0 ]; then (pipenv run python3 recon-ng \"\$@\");fi)" > /usr/local/bin/recon-ng'
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/recon-ng/ && if [ \$(checksudo) = 0 ]; then (pipenv run python3 recon-cli \"\$@\");fi)" > /usr/local/bin/recon-cli'
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/recon-ng/ && if [ \$(checksudo) = 0 ]; then (pipenv run python3 recon-web \"\$@\");fi)" > /usr/local/bin/recon-web'
sudo chmod +x /usr/local/bin/recon-*
pipenv_in olefile pypdf3 lxml # recon/domains-contacts/metacrawler
pipenv_in pyaes # recon/domains-credentials/pwnedlist/account_creds
pipenv_in pycryptodome # recon/domains-credentials/pwnedlist/domain_creds
pipenv_in bs4 # recon/contacts-contacts/abc
bash -c 'echo -e "marketplace install /\nexit" > modules.rc'
bash -c 'echo -e "keys add binaryedge_api <key>\nkeys add bing_api <key>\nkeys add builtwith_api <key>\nkeys add censysio_id <key>\nkeys add censysio_secret <key>\nkeys add flickr_api <key>\nkeys add fullcontact_api <key>\nkeys add github_api <key>\nkeys add google_api <key>\nkeys add hashes_api <key>\nkeys add hibp_api <key>\nkeys add ipinfodb_api <key>\nkeys add ipstack_api <key>\nkeys add namechk_api <key>\nkeys add pwnedlist_api <key>\nkeys add pwnedlist_iv <key>\nkeys add pwnedlist_secret <key>\nkeys add shodan_api <key>\nkeys add twitter_api <key>\nkeys add twitter_secret <key>\nkeys add virustotal_api <key>\nexit" > api.rc'

section "Installing smap"
URL_SMAP=$(url_latest 'https://api.github.com/repos/s0md3v/Smap/releases/latest' 'linux_amd64.tar.')
mkdir /opt/smap/
cd /opt/smap/
run_logged "download $URL_SMAP" wget -q "$URL_SMAP"
run_logged "extract smap" tar xvf *linux_amd64.tar.*
mv smap_*/* .
rm -r *linux_amd64.tar.* smap_*
chmod +x smap
sudo ln -sf /opt/smap/smap /usr/local/bin/smap
check_app 'smap' '/opt/smap/smap'

# ---------- AD WINDOWS ----------

section "Installing mimikatz"
URL_MIMIKATZ=$(url_latest 'https://api.github.com/repos/gentilkiwi/mimikatz/releases/latest' 'mimikatz_trunk.zip')
mkdir /opt/mimikatz
dl "$URL_MIMIKATZ" '/opt/mimikatz/mimikatz.zip'
cd /opt/mimikatz/
run_logged "extract mimikatz" unzip -n mimikatz.zip
sudo rm mimikatz.zip
check_app 'mimikatz' '/opt/mimikatz/x64/mimikatz.exe'

section "Installing NtdsAudit"
URL_NTDSAUDIT=$(url_latest 'https://api.github.com/repos/Dionach/NtdsAudit/releases/latest' 'NtdsAudit.exe')
mkdir /opt/ntdsaudit
dl "$URL_NTDSAUDIT" '/opt/ntdsaudit/NtdsAudit.exe'
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/ntdsaudit && wine NtdsAudit.exe \"\$@\")" > /usr/local/bin/ntdsaudit'
sudo chmod +x /usr/local/bin/ntdsaudit
check_app 'ntdsaudit' '/opt/ntdsaudit/NtdsAudit.exe'

section "Installing NTDSDumpEx"
URL_NTDSDUMPEX=$(url_latest 'https://api.github.com/repos/zcgonvh/NTDSDumpEx/releases/latest' 'NTDSDumpEx.zip')
cd /opt/
run_logged "download $URL_NTDSDUMPEX" wget -q "$URL_NTDSDUMPEX"
run_logged "extract ntdsdumpex" unzip -n NTDSDumpEx.zip -d ntdsdumpex
sudo rm NTDSDumpEx.zip
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/ntdsdumpex && wine NTDSDumpEx.exe \"\$@\")" > /usr/local/bin/ntdsdumpex'
sudo chmod +x /usr/local/bin/ntdsdumpex
check_app 'ntdsdumpex' '/opt/ntdsdumpex/NTDSDumpEx.exe'

section "Installing NetExec"
pipx_in git+https://github.com/Pennyw0rth/netexec
check_app 'netexec' 'nxc'

section "Installing evil-winrm"
apt_in libreadline-dev libncurses-dev   # Ruby 3.3 drops stdlib readline; evil-winrm's readline-ext gem needs these headers to build
sudo gem install evil-winrm # https://github.com/Hackplayers/evil-winrm
check_app 'evil-winrm' 'evil-winrm'

section "Installing ruler"
URL_RULER=$(url_latest 'https://api.github.com/repos/sensepost/ruler/releases/latest' 'linux64')
mkdir /opt/ruler
cd /opt/ruler/
run_logged "download $URL_RULER" wget -q "$URL_RULER"
sudo chmod +x ruler-linux64
sudo ln -sf /opt/ruler/ruler-linux64 /usr/local/bin/ruler
check_app 'ruler' '/opt/ruler/ruler-linux64'

if [ "$ENABLE_SPRAYINGTOOLKIT" = 1 ]; then
section "Installing SprayingToolkit"
python3 -m venv /opt/sprayingtoolkit/venv
/opt/sprayingtoolkit/venv/bin/pip install -q /opt/sprayingtoolkit
for _t in aerosol atomizer spindrift vaporizer; do
  sudo tee /usr/local/bin/$_t >/dev/null <<EOF
#!/bin/bash
(cd /opt/sprayingtoolkit && exec venv/bin/python $_t.py "\$@")
EOF
  sudo chmod +x /usr/local/bin/$_t
done
check_app 'sprayingtoolkit' '/opt/sprayingtoolkit' 
fi

section "Installing kerbrute"
URL_KERBRUTE=$(url_latest 'https://api.github.com/repos/ropnop/kerbrute/releases/latest' 'linux_amd64')
mkdir /opt/kerbrute
cd /opt/kerbrute/
run_logged "download $URL_KERBRUTE" wget -q "$URL_KERBRUTE"
sudo chmod +x kerbrute_linux_amd64
sudo ln -sf /opt/kerbrute/kerbrute_linux_amd64 /usr/local/bin/kerbrute
check_app 'kerbrute' '/opt/kerbrute/kerbrute_linux_amd64'

section "Installing Seth"
clone 'https://github.com/SySS-Research/Seth' '/opt/seth'
python3 -m venv /opt/seth/venv
/opt/seth/venv/bin/pip install -q -r /opt/seth/requirements.txt
apt_in dsniff
sudo tee /usr/local/bin/seth >/dev/null <<'EOF'
#!/bin/bash
(cd /opt/seth && exec sudo ./seth.sh "$@")
EOF
sudo chmod +x /usr/local/bin/seth
check_app 'seth' '/opt/seth/seth.sh' 

if [ "$ENABLE_FUZZBUNCH" = 1 ]; then
section "Installing FUZZBUNCH"
clone 'https://github.com/mdiazcl/fuzzbunch-debian' "$HOME/.wine/drive_c/fuzzbunch-debian"
bash -c "echo -e 'Windows Registry Editor Version 5.00\n\n[HKEY_CURRENT_USER\\\Environment]\n\"Path\"=\"c:\\\\\windows;c:\\\\\windows\\\\\system;C:\\\\\Python26;C:\\\\\\\fuzzbunch-debian\\\\\windows\\\\\\\fuzzbunch\"' > $HOME/.wine/drive_c/system.reg"
bash -c "wine regedit.exe /s c:\\\system.reg"
# Python 2.6 - silent MSI install (defaults to C:\Python26, matching the PATH set above)
wine msiexec /i 'C:\fuzzbunch-debian\installers\python-2.6.msi' /qn
# pywin32 - the bdist_wininst .exe has no silent switch, so unpack it (it is a zip) into
# site-packages and run its post-install instead of the GUI wizard
unzip -o "$HOME/.wine/drive_c/fuzzbunch-debian/installers/pywin32-219.win32-py2.6.exe" -d "$HOME/.wine/drive_c/pywin32-tmp" >/dev/null 2>&1 || true
cp -rf "$HOME/.wine/drive_c/pywin32-tmp/PLATLIB/." "$HOME/.wine/drive_c/Python26/Lib/site-packages/" 2>/dev/null || true
wine 'C:\Python26\python.exe' 'C:\Python26\Lib\site-packages\pywin32_postinstall.py' -install -quiet 2>/dev/null || true
rm -rf "$HOME/.wine/drive_c/pywin32-tmp"
mkdir /opt/fuzzbunch
dl 'https://upload.wikimedia.org/wikipedia/commons/8/8d/Seal_of_the_U.S._National_Security_Agency.svg' '/opt/fuzzbunch/logo.svg'
sudo bash -c 'echo -e "#!/bin/bash\n(cd \$HOME/.wine/drive_c/fuzzbunch-debian/windows && wine cmd.exe /C python fb.py \"\$@\")" > /usr/local/bin/fuzzbunch'
sudo chmod +x /usr/local/bin/fuzzbunch
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=FUZZBUNCH\nExec=gnome-terminal --window -- fuzzbunch\nIcon=/opt/fuzzbunch/logo.svg\nCategories=Application;" > /usr/share/applications/fuzzbunch.desktop'
check_app 'fuzzbunch' "$HOME/.wine/drive_c/fuzzbunch-debian/windows/fb.py"
fi

# ---------- WEB ----------

section "Installing Burp Suite Professional Edition"
  dl 'https://portswigger.net/burp/releases/download?product=pro&type=Linux' /opt/install.sh && sudo chmod +x /opt/install.sh
  sudo /opt/install.sh -dir /opt/burpsuitepro -overwrite -q
  sudo rm /opt/install.sh
  sudo rename -d "s/(?:.*)BurpSuitePro.desktop/BurpSuitePro.desktop/" /usr/share/applications/*BurpSuitePro.desktop
  sudo bash -c "echo -e '\nActions=app1;\n\n[Desktop Action app1]\nName=Start Collaborator Server\nExec=gnome-terminal --window -- bash -c '\''echo \"config file location: /opt/burpsuitepro/\" && echo \"\" && cd /opt/burpsuitepro/ && sudo java -Xms10m -Xmx200m -XX:GCTimeRatio=19 -jar burpsuite_pro.jar --collaborator-server --collaborator-config=collaborator.config'\''' >> '/usr/share/applications/BurpSuitePro.desktop'"
  sudo touch /opt/burpsuitepro/collaborator.config
check_app 'burpsuitepro' '/opt/burpsuitepro/BurpSuitePro'
dl 'https://repo1.maven.org/maven2/org/python/jython-standalone/2.7.0/jython-standalone-2.7.0.jar' "$HOME/Documents/jython-standalone-2.7.0.jar"
check_app 'burpsuite extension: jython' "$HOME/Documents/jython-standalone-2.7.0.jar"

section "Installing smuggler"
clone 'https://github.com/defparam/smuggler' '/opt/smuggler'
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/smuggler && if [ \$(checksudo) = 0 ]; then (python3 ./smuggler.py \"\$@\");fi)" > /usr/local/bin/smuggler'
sudo chmod +x /usr/local/bin/smuggler
check_app 'smuggler' '/opt/smuggler/smuggler.py'

section "Installing Swagger UI"
clone 'https://github.com/swagger-api/swagger-ui' '/opt/swagger-ui'
dl 'https://upload.wikimedia.org/wikipedia/commons/a/ab/Swagger-logo.png' '/opt/swagger-ui/logo.png'
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Swagger UI\nExec=firefox /opt/swagger-ui/dist/index.html\nIcon=/opt/swagger-ui/logo.png\nCategories=Application;" > /usr/share/applications/swagger-ui.desktop'
check_app 'swagger ui' '/opt/swagger-ui/dist/index.html'

section "Installing Swagger Editor"
sudo docker pull swaggerapi/swagger-editor
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Swagger Editor\nExec=firefox http://localhost:8081\nIcon=/opt/swagger-ui/logo.png\nCategories=Application;\nActions=app1;app2;\n\n[Desktop Action app1]\nName=Start Server\nExec=bash -c '\''notify-send \"Swagger Editor\" \"Starting server...\"; sudo docker run --rm -d -p 8081:80 --name swagger-editor swaggerapi/swagger-editor && notify-send \"Swagger Editor\" \"Server started - http://localhost:8081\" || notify-send \"Swagger Editor\" \"Start failed\"'\''\n\n[Desktop Action app2]\nName=Stop Server\nExec=bash -c '\''notify-send \"Swagger Editor\" \"Stopping server...\"; sudo docker stop swagger-editor && notify-send \"Swagger Editor\" \"Server stopped\" || notify-send \"Swagger Editor\" \"Stop failed\"'\''" > /usr/share/applications/swagger-editor.desktop'
check_app 'swagger-editor' 'docker'

section "Installing Swagger-EZ"
clone 'https://github.com/RhinoSecurityLabs/swagger-ez' '/opt/swagger-ez'
dl 'https://avatars0.githubusercontent.com/u/11430746' '/opt/swagger-ez/logo.png'
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Swagger-EZ\nExec=firefox /opt/swagger-ez/index.html\nIcon=/opt/swagger-ez/logo.png\nCategories=Application;" > /usr/share/applications/swagger-ez.desktop'
check_app 'swagger-ez' '/opt/swagger-ez/index.html'

section "Installing sqlmap"
clone 'https://github.com/sqlmapproject/sqlmap' '/opt/sqlmap'
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/sqlmap/ && python3 sqlmap.py \"\$@\")" > /usr/local/bin/sqlmap'
sudo chmod +x /usr/local/bin/sqlmap
check_app 'sqlmap' '/opt/sqlmap/sqlmap.py'

section "Installing jsql-injection"
URL_JSQL=$(url_latest 'https://api.github.com/repos/ron190/jsql-injection/releases' '.jar') # /releases (not /latest): jsql publishes only pre-releases
mkdir /opt/jsql-injection/
dl "$URL_JSQL" '/opt/jsql-injection/jsql-injection.jar'
dl 'https://raw.githubusercontent.com/ron190/jsql-injection/master/view/src/main/resources/swing/images/icons/app.svg' '/opt/jsql-injection/logo.svg'
sudo bash -c 'echo -e "#!/bin/bash\n(java -jar /opt/jsql-injection/jsql-injection.jar \"\$@\")" > /usr/local/bin/jsql'
sudo chmod +x /usr/local/bin/jsql
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=jSQL Injection\nExec=gnome-terminal --window -- jsql\nIcon=/opt/jsql-injection/logo.svg\nCategories=Application;" > /usr/share/applications/jsql.desktop'
check_app 'jsql-injection' '/opt/jsql-injection/jsql-injection.jar'

section "Installing nikto"
clone 'https://github.com/sullo/nikto' '/opt/nikto'
cd /opt/nikto/program
sudo ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto
check_app 'nikto' 'nikto'

section "Installing shcheck"
pipx_in shcheck
check_app 'shcheck' 'shcheck.py'

section "Installing jsrelease"
go install github.com/wantafanta/jsrelease@latest
sudo ln -sf "${GOBIN}/jsrelease" /usr/local/bin/jsrelease
check_app 'jsrelease' 'jsrelease'

section "Installing ffuf"
URL_FFUF=$(url_latest 'https://api.github.com/repos/ffuf/ffuf/releases/latest' 'linux_amd64.tar.gz')
mkdir /opt/ffuf/
cd /opt/ffuf/
run_logged "download $URL_FFUF" wget -q "$URL_FFUF"
run_logged "extract ffuf" tar xvf *linux_amd64.tar.gz
sudo rm *linux_amd64.tar.gz
chmod +x ffuf
sudo ln -sf /opt/ffuf/ffuf /usr/local/bin/ffuf
check_app 'ffuf' '/opt/ffuf/ffuf'

section "Installing testssl.sh"
clone 'https://github.com/testssl/testssl.sh' '/opt/testssl.sh'
sudo bash -c 'echo -e "#!/bin/bash\n(/opt/testssl.sh/testssl.sh \"\$@\")" > /usr/local/bin/testssl.sh'
sudo chmod +x /usr/local/bin/testssl.sh
check_app 'testssl.sh' '/opt/testssl.sh/testssl.sh'

section "Installing Gobuster"
URL_GOBUSTER=$(url_latest 'https://api.github.com/repos/OJ/gobuster/releases/latest' 'Linux_x86_64')
mkdir /opt/gobuster
cd /opt/gobuster/
dl "$URL_GOBUSTER" gobuster.tar.gz
run_logged "extract gobuster" tar xvf 'gobuster.tar.gz'
sudo rm 'gobuster.tar.gz'
sudo chmod +x gobuster
sudo ln -sf /opt/gobuster/gobuster /usr/local/bin/gobuster
check_app 'gobuster' '/opt/gobuster/gobuster'

section "Installing feroxbuster"
mkdir /opt/feroxbuster
cd /opt/feroxbuster/
curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/master/install-nix.sh | bash
sudo chmod +x feroxbuster
sudo ln -sf /opt/feroxbuster/feroxbuster /usr/local/bin/feroxbuster

URL_DIRBUSTER_LISTS='https://netix.dl.sourceforge.net/project/dirbuster/DirBuster%20Lists/Current/DirBuster-Lists.tar.bz2'
cd /opt/
run_logged "download $URL_DIRBUSTER_LISTS" wget -q "$URL_DIRBUSTER_LISTS"
run_logged "extract dirbuster-lists" tar xvf DirBuster-Lists.tar.bz2
mv DirBuster-Lists dirbuster-lists
sudo rm DirBuster-Lists.tar.bz2
check_app 'feroxbuster' 'feroxbuster'

section "Installing dirble"
URL_DIRBLE=$(url_latest 'https://api.github.com/repos/Isona/dirble/releases/latest' 'x86_64-linux')
cd /opt/
dl "$URL_DIRBLE" dirble.zip
run_logged "extract dirble" sudo unzip -o dirble.zip -d /opt   # zip contains a top-level dirble/ folder -> /opt/dirble/
sudo rm -f dirble.zip
sudo chmod +x /opt/dirble/dirble
sudo ln -sf /opt/dirble/dirble /usr/local/bin/dirble
check_app 'dirble' 'dirble'

section "Installing recursebuster"
URL_RECURSEBUSTER=$(url_latest 'https://api.github.com/repos/C-Sto/recursebuster/releases/latest' 'recursebuster_elf')
URL_RECURSEBUSTER_README='https://raw.githubusercontent.com/C-Sto/recursebuster/master/README.md'
mkdir /opt/recursebuster
cd /opt/recursebuster/
run_logged "download $URL_RECURSEBUSTER" wget -q "$URL_RECURSEBUSTER"
run_logged "download $URL_RECURSEBUSTER_README" wget -q "$URL_RECURSEBUSTER_README"
sudo chmod +x recursebuster_elf
sudo ln -sf /opt/recursebuster/recursebuster_elf /usr/local/bin/recursebuster
check_app 'recursebuster' '/opt/recursebuster/recursebuster_elf'

section "Installing XSStrike"
cd /opt/xsstrike/
pipenv_in -r requirements.txt
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/xsstrike && if [ \$(checksudo) = 0 ]; then (pipenv run python3 xsstrike.py \"\$@\");fi)" > /usr/local/bin/xsstrike'
sudo chmod +x /usr/local/bin/xsstrike
URL_GECKODRIVER=$(url_latest 'https://api.github.com/repos/mozilla/geckodriver/releases/latest' 'linux64')
dl "$URL_GECKODRIVER" geckodriver.tar.gz
run_logged "extract geckodriver" tar -xzf geckodriver.tar.gz
rm -f geckodriver.tar.gz
sudo chmod +x geckodriver
sudo mv geckodriver '/usr/local/bin'

section "Installing WPScan"
sudo gem install wpscan
wpscan --update
check_app 'wpscan' 'wpscan'

section "Installing joomscan"
perl -i -pe 'y|\r||d' /opt/joomscan/joomscan.pl
sudo bash -c 'echo -e "#!/bin/bash\n(/opt/joomscan/joomscan.pl \"\$@\")" > /usr/local/bin/joomscan'
sudo chmod +x /usr/local/bin/joomscan
check_app 'joomscan' '/opt/joomscan/joomscan.pl'

section "Installing ODAT: Oracle Database Attacking Tool"
URL_ODAT=$(url_latest 'https://api.github.com/repos/quentinhardy/odat/releases/latest' 'x86_64')
cd /opt/
run_logged "download $URL_ODAT" wget -q "$URL_ODAT"
run_logged "extract odat" tar xf odat*.tar.gz
sudo rm odat*.tar.gz
mv odat*/ odat/ 2>/dev/null || true
sudo ln -sf /opt/odat/odat* /usr/local/bin/odat
check_app 'odat' '/usr/local/bin/odat' 

section "Installing fuxploider"
clone 'https://github.com/almandin/fuxploider' '/opt/fuxploider'
cd /opt/fuxploider/
pipenv_in -r requirements.txt
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/fuxploider && if [ \$(checksudo) = 0 ]; then (pipenv run python3 fuxploider.py \"\$@\");fi)" > /usr/local/bin/fuxploider'
sudo chmod +x /usr/local/bin/fuxploider

section "Installing SSTImap (tplmap successor)"
clone 'https://github.com/vladko312/SSTImap' '/opt/sstimap'
python3 -m venv /opt/sstimap/venv
/opt/sstimap/venv/bin/pip install -q -r /opt/sstimap/requirements.txt
sudo tee /usr/local/bin/sstimap >/dev/null <<'EOF'
#!/bin/bash
(cd /opt/sstimap && exec venv/bin/python sstimap.py "$@")
EOF
sudo chmod +x /usr/local/bin/sstimap
check_app 'sstimap' '/opt/sstimap/sstimap.py' 

section "Installing BeEF"
apt_in ruby ruby-dev
cd /opt/beef/
bundle config set without 'test development'
bundle install
sudo ./update-geoipdb
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/beef && ./beef \"\$@\")" > /usr/local/bin/beef'
sudo chmod +x /usr/local/bin/beef
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=BeEF\nExec=gnome-terminal --window -- beef\nIcon=/opt/beef/extensions/admin_ui/media/images/beef.png\nCategories=Application;\nActions=app1;\n\n[Desktop Action app1]\nName=Web UI\nExec=firefox http://localhost:3000/ui/panel" > /usr/share/applications/beef.desktop'
check_app 'beef' '/opt/beef/beef'

section "Installing ProjectDiscovery's Open Source Tool Manager (PDTM)"
run_logged "go install pdtm" go install -v github.com/projectdiscovery/pdtm/cmd/pdtm@latest
"${GOBIN}/pdtm" -i mapcidr,naabu,nuclei
"${GOBIN}/nuclei" -ut -ud '/opt/nuclei-templates/' 2>/dev/null || true
sudo ln -sf "${GOBIN}/pdtm" /usr/local/bin/
sudo ln -sf "${GOBIN}/nuclei" /usr/local/bin/ 2>/dev/null || true
check_app 'pdtm' "/usr/local/bin/pdtm"

# ---------- WIRELESS ----------

section "Installing Kismet"
wget -O - https://www.kismetwireless.net/repos/kismet-release.gpg.key --quiet | sudo gpg --dearmor -o /usr/share/keyrings/kismet-archive-keyring.gpg
sudo chmod a+r /usr/share/keyrings/kismet-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/kismet-archive-keyring.gpg] https://www.kismetwireless.net/repos/apt/release/$(lsb_release -cs) $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/kismet.list >/dev/null
{ sudo apt-get update || true; } && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y kismet
sudo usermod -aG kismet ${USER}
check_app 'kismet' 'kismet'

section "Installing GPS Utils"
apt_in gpsd gpsd-clients
check_app 'gpsd-clients' 'cgps'

section "Installing aircrack and mdk3"
apt_in aircrack-ng mdk3

section "Updating OUI Database"
sudo airodump-ng-oui-update

section "Installing coWPAtty"
apt_in cowpatty

section "Installing Fluxion"
apt_in hostapd lighttpd mdk4 dsniff php-cgi xterm isc-dhcp-server
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/fluxion && ./fluxion.sh \"\$@\")" > /usr/local/bin/fluxion'
sudo chmod +x /usr/local/bin/fluxion
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Fluxion\nExec=gnome-terminal --window -- sudo fluxion\nIcon=/opt/fluxion/logos/logo.jpg\nCategories=Application;" > /usr/share/applications/fluxion.desktop'
check_app 'fluxion' '/usr/local/bin/fluxion'

section "Installing crEAP"
clone 'https://github.com/p0dalirius/crEAP' /opt/creap
cd /opt/creap/
pipenv_in
sudo apt-get install -y python3-scapy
sudo bash -c 'echo -e "#!/bin/bash\n(cd /opt/creap/ && if [ \$(checksudo) = 0 ]; then (pipenv run sudo python3 crEAP.py \"\$@\");fi)" > /usr/local/bin/creap'
sudo chmod +x /usr/local/bin/creap

section "Installing wifite"
apt_in wifite tshark

section "Installing hcxtools"
apt_in libcurl4-openssl-dev libssl-dev zlib1g-dev libpcap-dev pkg-config
cd /opt/hcxtools/
sudo make && sudo make install
check_app 'hcxtools' 'hcxpcapngtool'
command -v hcxpcapngtool >/dev/null && { cd / && sudo rm -rf /opt/hcxtools; }

section "Installing hcxdumptool"
apt_in libpcap-dev libssl-dev pkg-config
cd /opt/hcxdumptool/
sudo make && sudo make install
check_app 'hcxdumptool' 'hcxdumptool'
command -v hcxdumptool >/dev/null && { cd / && sudo rm -rf /opt/hcxdumptool; }

section "Installing bully"
cd /opt/bully/src/
sudo make && sudo make install
check_app 'bully' 'bully'
command -v bully >/dev/null && { cd / && sudo rm -rf /opt/bully; }

# ---------- CRACKING ----------

section "Installing File Cracks"
apt_in fcrackzip

section "Installing bruteforce-salted-openssl"
sudo apt-get install -y autoconf
clone 'https://github.com/glv2/bruteforce-salted-openssl' '/opt/bruteforce-salted-openssl'
cd /opt/bruteforce-salted-openssl
bash autogen.sh
bash configure
make
sudo make install
check_app 'bruteforce-salted-openssl' '/usr/local/bin/bruteforce-salted-openssl'
command -v bruteforce-salted-openssl >/dev/null && { cd / && sudo rm -rf /opt/bruteforce-salted-openssl; }

section "Installing patator"
sudo apt-get install -y libcurl4-openssl-dev python3-dev libssl-dev # pycurl
sudo apt-get install -y clang # on 24.04 patator builds against a fetched standalone py3.14, whose C-ext builds (pycurl, mysqlclient) use clang
sudo apt-get install -y ldap-utils # ldapsearch
sudo apt-get install -y default-libmysqlclient-dev pkg-config # mysqlclient
sudo apt-get install -y ike-scan unzip default-jdk
sudo apt-get install -y libsqlite3-dev libsqlcipher-dev # pysqlcipher
clone 'https://github.com/lanjelot/patator' /opt/patator
sed -i "/cx_Oracle/d" /opt/patator/pyproject.toml   # unused dep (no oracle refs in patator.py), won't build on py3.14
pipx_in --python 3.14 --fetch-python=missing /opt/patator   # patator needs py>=3.13; pin 3.14 and fetch it on 24.04 (py3.12)
check_app 'patator' 'patator'

sudo ln -sf /usr/local/bin/patator /usr/bin/ftp_login
sudo ln -sf /usr/local/bin/patator /usr/bin/ssh_login
sudo ln -sf /usr/local/bin/patator /usr/bin/telnet_login
sudo ln -sf /usr/local/bin/patator /usr/bin/smtp_login
sudo ln -sf /usr/local/bin/patator /usr/bin/smtp_vrfy
sudo ln -sf /usr/local/bin/patator /usr/bin/smtp_rcpt
sudo ln -sf /usr/local/bin/patator /usr/bin/finger_lookup
sudo ln -sf /usr/local/bin/patator /usr/bin/http_fuzz
sudo ln -sf /usr/local/bin/patator /usr/bin/rdp_gateway
sudo ln -sf /usr/local/bin/patator /usr/bin/ajp_fuzz
sudo ln -sf /usr/local/bin/patator /usr/bin/pop_login
sudo ln -sf /usr/local/bin/patator /usr/bin/pop_passd
sudo ln -sf /usr/local/bin/patator /usr/bin/imap_login
sudo ln -sf /usr/local/bin/patator /usr/bin/ldap_login
sudo ln -sf /usr/local/bin/patator /usr/bin/dcom_login
sudo ln -sf /usr/local/bin/patator /usr/bin/smb_login
sudo ln -sf /usr/local/bin/patator /usr/bin/smb_lookupsid
sudo ln -sf /usr/local/bin/patator /usr/bin/rlogin_login
sudo ln -sf /usr/local/bin/patator /usr/bin/vmauthd_login
sudo ln -sf /usr/local/bin/patator /usr/bin/mssql_login
sudo ln -sf /usr/local/bin/patator /usr/bin/oracle_login
sudo ln -sf /usr/local/bin/patator /usr/bin/mysql_login
sudo ln -sf /usr/local/bin/patator /usr/bin/mysql_query
sudo ln -sf /usr/local/bin/patator /usr/bin/rdp_login
sudo ln -sf /usr/local/bin/patator /usr/bin/pgsql_login
sudo ln -sf /usr/local/bin/patator /usr/bin/vnc_login
sudo ln -sf /usr/local/bin/patator /usr/bin/dns_forward
sudo ln -sf /usr/local/bin/patator /usr/bin/dns_reverse
sudo ln -sf /usr/local/bin/patator /usr/bin/snmp_login
sudo ln -sf /usr/local/bin/patator /usr/bin/ike_enum
sudo ln -sf /usr/local/bin/patator /usr/bin/unzip_pass
sudo ln -sf /usr/local/bin/patator /usr/bin/keystore_pass
sudo ln -sf /usr/local/bin/patator /usr/bin/sqlcipher_pass
sudo ln -sf /usr/local/bin/patator /usr/bin/umbraco_crack
sudo ln -sf /usr/local/bin/patator /usr/bin/tcp_fuzz

section "Installing John the Ripper"
apt_in john

section "Installing hashcat"
URL_HASHCAT=$(url_latest 'https://api.github.com/repos/hashcat/hashcat/releases/latest' 'hashcat')
cd /opt/
run_logged "download $URL_HASHCAT" wget -q "$URL_HASHCAT"
run_logged "extract hashcat" 7zr -aos x hashcat-*.7z
sudo rm hashcat-*.7z
mv hashcat-*/ hashcat/
sudo ln -sf /opt/hashcat/hashcat.bin /usr/local/bin/hashcat
apt_in ocl-icd-libopencl1 pocl-opencl-icd intel-opencl-icd
# PoCL (CPU OpenCL) is hashcat's only device on a GPU-less VM. The batch above
# is all-or-nothing, so a transient fetch blip on one package can drop pocl;
# if it's missing, refresh the index and try once more.
dpkg -s pocl-opencl-icd >/dev/null 2>&1 \
  || { sudo apt-get update >>"$LOG_FILE" 2>&1 || true; apt_in pocl-opencl-icd; }
if ! compgen -G '/etc/OpenCL/vendors/*.icd' >/dev/null 2>&1; then
  warn "No OpenCL ICD registered in /etc/OpenCL/vendors — 'hashcat -I' will show no devices."
fi
check_app 'hashcat' '/opt/hashcat/hashcat.bin'

section "Installing hashcat-utils"
clone 'https://github.com/hashcat/hashcat-utils' /opt/hashcat-utils
make -C /opt/hashcat-utils   # root Makefile is `include src/Makefile`; paths resolve from the repo root, binaries land in bin/
check_app 'hashcat-utils' '/opt/hashcat-utils/bin/cap2hccapx.bin'

section "Installing Crackerjack (hashcat GUI)"
clone 'https://github.com/ctxis/crackerjack' '/opt/crackerjack'
cd /opt/crackerjack/
pipenv_in -r requirements.txt
pipenv_in packaging
pipenv run flask db init
pipenv run flask db migrate
pipenv run flask db upgrade
export FLASK_ENV=development
export FLASK_APP=app
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=Crackerjack\nExec=firefox http://127.0.0.1:5000\nIcon=/opt/crackerjack/app/static/images/favicon.png\nCategories=Application;\nActions=app1;\n\n[Desktop Action app1]\nName=Start Server\nExec=gnome-terminal --window -- bash -c '\''cd /opt/crackerjack && pipenv run flask run'\''" > /usr/share/applications/crackerjack.desktop'

section "Installing Hash-Buster"
cd /opt/hash-buster/
sudo make install
check_app 'hash-buster' 'buster'
command -v buster >/dev/null && { cd / && sudo rm -rf /opt/hash-buster; }

section "bopscrk (Before Outset PaSsword CRacKing)"
pipx_in bopscrk

# ---------- PAYLOAD ----------

section "Installing pwndrop"
URL_PWNDROP=$(url_latest 'https://api.github.com/repos/kgretzky/pwndrop/releases/latest' 'linux-amd64')
cd /opt/
run_logged "download $URL_PWNDROP" wget -q "$URL_PWNDROP"
run_logged "extract pwndrop" tar zxvf *linux-amd64.tar.gz
sudo rm -r *linux-amd64.tar.gz
cd /opt/pwndrop/
sudo ./pwndrop install
sudo bash -c 'echo -e "[Desktop Entry]\nType=Application\nName=pwndrop\nExec=firefox http://localhost/pwndrop\nIcon=/opt/pwndrop/admin/favicon.png\nCategories=Application;\nActions=app1;app2;\n\n[Desktop Action app1]\nName=Start Service\nExec=bash -c '\''notify-send \"pwndrop\" \"Starting service...\"; sudo /opt/pwndrop/pwndrop start -no-autocert -no-dns && notify-send \"pwndrop\" \"Service started - http://localhost/pwndrop\"'\''\n\n[Desktop Action app2]\nName=Stop Service\nExec=bash -c '\''notify-send \"pwndrop\" \"Stopping service...\"; sudo /opt/pwndrop/pwndrop stop && notify-send \"pwndrop\" \"Service stopped\" || notify-send \"pwndrop\" \"Stop failed\"'\''" > /usr/share/applications/pwndrop.desktop'
sudo systemctl disable pwndrop.service
check_app 'pwndrop' '/opt/pwndrop/pwndrop'

# ---------- HARDWARE ----------

if [ "$ENABLE_PROXMARK3" = 1 ]; then
section "Installing proxmark3"
clone 'https://github.com/RfidResearchGroup/proxmark3' '/opt/proxmark3'
apt_in build-essential pkg-config libreadline-dev gcc-arm-none-eabi libnewlib-dev qtbase5-dev libbz2-dev liblz4-dev libbluetooth-dev libpython3-dev libssl-dev libgd-dev
sudo adduser ${USER} dialout
cd /opt/proxmark3/
make clean && make -j"$(nproc)"
sudo make install
check_app 'proxmark3' '/usr/local/bin/pm3' 
fi

section "Credentials: Metasploit database"
if [ -f /opt/metasploit-framework/embedded/framework/config/database.yml ]; then
  MSF_PASS="$(gen_pass)"
  MSF_ROLE="metasploit_framework_development"
  MSF_DB="metasploit_framework_development"
  sudo sed -i "s/^  password:.*/  password: ${MSF_PASS}/g" \
    /opt/metasploit-framework/embedded/framework/config/database.yml
  if sudo -u postgres psql -tAc \
       "SELECT 1 FROM pg_roles WHERE rolname='${MSF_ROLE}'" | grep -q 1; then
    sudo -u postgres psql -c "ALTER USER ${MSF_ROLE} WITH PASSWORD '${MSF_PASS}';"
  else
    sudo -u postgres psql -c "CREATE USER ${MSF_ROLE} WITH PASSWORD '${MSF_PASS}';"
  fi
  sudo -u postgres psql -tAc \
    "SELECT 1 FROM pg_database WHERE datname='${MSF_DB}'" | grep -q 1 \
    || sudo -u postgres psql -c "CREATE DATABASE ${MSF_DB} OWNER ${MSF_ROLE};"
  sudo -u postgres psql -c \
    "GRANT ALL PRIVILEGES ON DATABASE ${MSF_DB} TO ${MSF_ROLE};"
  vault_add "Metasploit DB" "$MSF_ROLE" "$MSF_PASS" "local postgres role"
else
  warn "Metasploit not found — skipping its DB credential."
fi

section "Credentials: neo4j"
if command -v neo4j-admin >/dev/null 2>&1; then
  NEO4J_PASS="$(gen_pass)"
  sudo neo4j-admin dbms set-initial-password "$NEO4J_PASS" 2>/dev/null \
    || sudo neo4j-admin set-initial-password "$NEO4J_PASS" 2>/dev/null \
    || warn "Could not set neo4j password (already initialised?)."
  vault_add "neo4j" "neo4j" "$NEO4J_PASS" "http://localhost:7474"
else
  warn "neo4j not found — skipping."
fi

section "Credentials: BeEF"
if [ -f /opt/beef/config.yaml ]; then
  BEEF_PASS="$(gen_pass)"
  sudo sed -i 's/user:.*/user:   "admin"/g'              /opt/beef/config.yaml
  sudo sed -i "s/passwd:.*/passwd: \"${BEEF_PASS}\"/g"   /opt/beef/config.yaml
  vault_add "BeEF" "admin" "$BEEF_PASS" "http://localhost:3000/ui/panel"
else
  warn "BeEF not found — skipping."
fi

section "Credentials: bettercap UI"
if sudo test -d /usr/local/share/bettercap/caplets; then
  BCAP_PASS="$(gen_pass)"
  for cap in http-ui https-ui; do
    f="/usr/local/share/bettercap/caplets/${cap}.cap"
    sudo test -f "$f" || continue
    sudo sed -i 's/^set api.rest.username.*/set api.rest.username admin/g' "$f"
    sudo sed -i "s/^set api.rest.password.*/set api.rest.password ${BCAP_PASS}/g" "$f"
  done
  vault_add "bettercap UI" "admin" "$BCAP_PASS" "http://localhost"
else
  warn "bettercap caplets not found — skipping."
fi

section "Credentials: pwndrop"
if sudo test -d /usr/local/pwndrop; then
  PWNDROP_PASS="$(gen_pass)"
  sudo tee /usr/local/pwndrop/pwndrop.ini >/dev/null <<EOF
[pwndrop]
data_dir   = /usr/local/pwndrop/data
admin_dir  = /usr/local/pwndrop/admin
listen_ip  = 127.0.0.1
http_port  = 80
https_port = 443

[setup]
username = "admin"
password = "${PWNDROP_PASS}"
redirect_url = ""
secret_path = "/pwndrop"
EOF
  vault_add "pwndrop" "admin" "$PWNDROP_PASS" "http://localhost/pwndrop"
else
  warn "pwndrop not found — skipping."
fi

EMPIRE_CFG=""
for c in /opt/empire/empire/server/config.yaml /opt/empire/server/config.yaml; do
  [ -f "$c" ] && EMPIRE_CFG="$c" && break
done
section "Credentials: Empire"
EMPIRE_PASS="$(gen_pass)"
if [ -n "$EMPIRE_CFG" ]; then
  sudo sed -i "s/^\( *username:\).*/\1 empireadmin/"        "$EMPIRE_CFG"
  sudo sed -i "s/^\( *password:\).*/\1 ${EMPIRE_PASS}/"     "$EMPIRE_CFG"
  vault_add "Empire" "empireadmin" "$EMPIRE_PASS" "$EMPIRE_CFG"
else
  warn "Empire config not found; recording upstream default instead."
  vault_add "Empire" "empireadmin" "password123" "UPSTREAM DEFAULT — change me"
fi

BH_COMPOSE="/opt/bloodhound-ce/examples/docker-compose"
section "Credentials: BloodHound CE"
if [ -d "$BH_COMPOSE" ]; then
  BH_PASS="$( (cd "$BH_COMPOSE" && sudo docker compose logs 2>/dev/null) \
    | grep -Eo 'Initial Password Set To:.*' | grep -Eo '[A-Za-z0-9]{12,}' | head -n1 )"
  if [ -n "$BH_PASS" ]; then
    vault_add "BloodHound CE" "admin" "$BH_PASS" "http://localhost:8080/ui/login"
  else
    vault_add "BloodHound CE" "admin" "(see: docker compose logs)" "$BH_COMPOSE — not started yet"
  fi
else
  warn "BloodHound CE compose not found — skipping."
fi

RUSER_UID="$(id -u "${USER}")"

section "Desktop favourites"
# GNOME's default terminal is Ptyxis on Ubuntu 26.04+, GNOME Terminal on older releases
if dpkg --compare-versions "$UBUNTU_VER" ge 26.04; then TERMINAL_DESKTOP='org.gnome.Ptyxis.desktop'; else TERMINAL_DESKTOP='org.gnome.Terminal.desktop'; fi
sudo -u "${USER}" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${RUSER_UID}/bus" \
  dconf write /org/gnome/shell/favorite-apps \
  "['firefox.desktop', 'org.gnome.Nautilus.desktop', '${TERMINAL_DESKTOP}', 'google-chrome.desktop', 'nessus.desktop', 'BurpSuiteCommunity.desktop', 'BurpSuitePro.desktop', 'cyberchef.desktop', 'metasploit-framework.desktop', 'empire.desktop', 'bloodhound-ce.desktop', 'bettercap.desktop', 'org.wireshark.Wireshark.desktop', 'pwndoc.desktop', 'md.obsidian.Obsidian.desktop']" \
  2>/dev/null || warn "Could not set dock favourites (no GNOME session?)."

section "Service tidy-up"
sudo systemctl stop lighttpd.service 2>/dev/null
sudo systemctl disable lighttpd.service 2>/dev/null

section "APT cleanup"
run_logged "autoremove" sudo apt-get autoremove -y

section "VMware display fix"
if [ "$XDG_SESSION_TYPE" = "wayland" ]; then
  info "Wayland session — skipping the Xorg open-vm-tools ordering tweak."
elif [ -f /lib/systemd/system/open-vm-tools.service ]; then
  sudo sed -i \
    's/Before=cloud-init-local.service/Before=cloud-init-local.service\nAfter=display-manager.service/g' \
    /lib/systemd/system/open-vm-tools.service
fi

section "GNOME terminal compatibility"
if dpkg --compare-versions "$UBUNTU_VER" ge 26.04; then
  # Ubuntu 26.04+ ships Ptyxis instead of gnome-terminal; rewrite launcher Exec lines
  run_logged "gnome-terminal -> ptyxis in .desktop files" \
    sudo find /usr/share/applications -maxdepth 1 -name '*.desktop' -type f \
      -exec sed -E -i 's/gnome-terminal (--window )?-- /ptyxis --new-window -- /g' {} +
fi

section "Desktop file permissions"
run_logged "chmod .desktop files" sudo find /usr/share/applications -maxdepth 1 -name "*.desktop" -type f -exec chmod 644 {} \;
run_logged "update desktop database" sudo update-desktop-database /usr/share/applications

section "Repo list permissions"
# ensure apt repo lists are world-readable (0644) — some installers still write them root-only (e.g. command-not-found needs them)
run_logged "chmod a+r apt repo lists" sudo find /etc/apt/sources.list.d -maxdepth 1 -type f -exec chmod a+r {} +

section "/opt permissions"
sudo chown -R "${USER}:${USER}" "$OPT"

section "Locate database"
run_logged "updatedb" sudo updatedb

section "Clear shell history"
: > "$HOME/.bash_history"
history -c 2>/dev/null || true

section "Summary"
ok "All modules stored in ${OPT}/"
log ""
log "Service credentials (randomly generated) are in: ${VAULT_FILE}"
log "  cat ${VAULT_FILE}"
log ""
log "Notes:"
log "  * BloodHound CE sets its admin password on first container start;"
log "    if it wasn't captured, check ${VAULT_FILE} or the container logs."

section "Done"
ok "Build complete. Log: $LOG_FILE"
if [ -s "$ERROR_LOG" ]; then
  warn "Some steps failed — review: $ERROR_LOG"
fi
log ""
log "Service credentials were written to: $VAULT_FILE"
log "  View them any time with:  cat $VAULT_FILE"
log ""

if [ "${SKIP_REBOOT:-0}" = "1" ]; then
  info "SKIP_REBOOT set — not rebooting."
else
  printf 'Press Enter to reboot (Ctrl-C to stay)... ' >&3
  read -r </dev/tty
  sudo systemctl reboot -i
fi
