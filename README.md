# RunBook

RunBook is a web portal for the routine checks of a web application test or an external infrastructure test. It runs on your Kali box, and you use it from your laptop's browser through an SSH tunnel. It's for one user.

You set up an engagement with its dates and in-scope targets, then run tools against them. You see each command before it runs and watch the output live. RunBook keeps the raw output of every job as evidence and turns it into findings you can rate, triage and export.

![The Run tab of a web application engagement, with its tools in stages](docs/screenshots/run-tab.png)

*The screenshots in this guide use a made-up client and sample results.*

## Contents

**Set up and fix**

- [Install](#install)
- [Start RunBook](#start-runbook)
- [Update](#update)
- [Fix a problem](#fix-a-problem)

**Use it**

- [User guide](#user-guide): from a new engagement to an export, step by step
- [Tools and the services they cover](#tools-and-the-services-they-cover)

**Look something up**

- [Reference](#reference): every feature, setting and tool in detail
- [Development](#development): adding a tool, tests and project layout

---

## Install

You need Kali (or another Debian-based system), Python 3.11 or newer, and a normal user that can use `sudo`.

```bash
git clone <your-repo-url> RunBook
cd RunBook
bash setup.sh
```

Run it as your normal user, not root. It asks for your `sudo` password once, and it's safe to run again at any time: it only installs what's missing.

It sets up RunBook, installs the testing tools you don't have, downloads Nuclei's templates and checks that RunBook works, without touching the network or a target. Along the way it asks up to four questions:

| Question | Default | What it means |
|---|---|---|
| Install the missing tools with apt now? | Yes | Installs every testing tool that isn't on the box yet |
| Set nmap's capabilities? | No | Asked only if nmap can't run UDP and SYN scans yet. Current Kali sets it up for you. **Recommended** if you're asked: it lets Nmap run them without root. [More](#udp-and-syn-scans) |
| Add the sudo rule? | No | Lets the Tool check page install tools for you. [What it allows](#installing-missing-tools) |
| Let nmap run as root without a password? | No | Asked only if you add the rule. It amounts to full root access, so set nmap's capabilities instead if you can |

### Setup options

| Option | What it does |
|---|---|
| `-y`, `--yes` | Installs missing tools without asking. It doesn't set nmap's capabilities or add the sudo rule: add the options below for those |
| `--nmap-caps` | Sets nmap's capabilities, for UDP and SYN scans, without asking |
| `--sudo-rule` | Adds or updates the Tool check sudo rule without asking. It takes `nmap` out of a rule that has it |
| `--sudo-nmap` | The same, but also lets `nmap` run as root without a password, which amounts to full root access |
| `--no-tools` | Sets up RunBook only, not the testing tools |
| `--tests` | Runs the whole test suite at the end, which takes a few minutes, instead of the quick check |
| `--skip-tests` | Skips the quick check at the end |
| `-h`, `--help` | Shows these options |

You can combine them. For example, to set everything up without questions, but without the sudo rule:

```bash
bash setup.sh --yes --nmap-caps
```

## Start RunBook

**1. On the Kali box:**

```bash
cd RunBook
./run.sh
```

Stop it with Ctrl+C. It also stops if you close the terminal it's running in, so for long scans start it inside `tmux`:

```bash
tmux new -s runbook        # then run ./run.sh, and press Ctrl+B then D to leave it running
tmux attach -t runbook     # to come back to it
```

**2. On your laptop, open an SSH tunnel:**

```bash
ssh -L 8000:127.0.0.1:8000 you@kali-box
```

**3. In your laptop's browser, open http://localhost:8000.**

Jobs keep running on the Kali box if you close the browser or the tunnel drops.

> **Keep it on localhost.** RunBook has no login, because only you can reach it through the tunnel. Don't change `bind` to a network address: anyone who could reach the port could run tools from your box.

### Check your tools

Open **Tool check**, in **Settings** (the cog in the top bar), before you use RunBook on client work, and again after updating Kali. It shows each tool's version, and whether your version still has every option RunBook uses. Tools that need attention are at the top, with how to install them.

![Tool check, showing each program's version and whether its options were found](docs/screenshots/tool-check.png)

## Update

Stop RunBook with Ctrl+C, then:

```bash
cd RunBook
git switch main
git pull
bash setup.sh
./run.sh
```

`setup.sh` installs any tools or Python packages the new version added. Add `--skip-tests` to make it quicker. Your engagements, findings, evidence and `config.toml` are kept, and RunBook updates its database by itself when it starts. For anything important, [make a backup](#10-back-up) first.

| After you… | Do this |
|---|---|
| update Kali, or nmap itself | Run `bash setup.sh --nmap-caps`. Updating nmap removes its permission for UDP and SYN scans. Then open Tool check |
| want newer Nuclei templates | Run `nuclei -update-templates`. RunBook never updates them during a scan |
| used `--sudo-rule` with an older RunBook | Run `bash setup.sh --sudo-rule` to cover the newer tools |

**Go back to an older version.** Find the commit you want, switch to it and start RunBook:

```bash
git log --oneline -10
git switch --detach <commit>
./run.sh
```

`git switch main` brings you back to the latest version.

**Remove RunBook.** Copy off any evidence and backups you need, then undo the two system changes, if you made them, and delete the folder. The testing tools stay installed.

```bash
sudo rm /etc/sudoers.d/runbook-installs    # the sudo rule
sudo setcap -r /usr/bin/nmap               # nmap's capabilities
```

## Fix a problem

Start with **Tool check**. If something's still wrong, `bash setup.sh` repairs most installs: it rebuilds a broken Python environment and installs what's missing.

### It won't install, start or open

| What you see | What to do |
|---|---|
| `Run bash setup.sh first.` | RunBook's Python environment is missing. Run `bash setup.sh` |
| `ModuleNotFoundError` when it starts, often after an update | Run `bash setup.sh` to install the Python packages the new version needs |
| `Permission denied` for `./run.sh` | Run `bash run.sh` |
| *RunBook is already running with this database* | It's running in another terminal. Open it in your browser, or stop that one first. Starting it twice changes nothing, and scans carry on |
| `address already in use` on the Kali box | Something else uses port 8000. Stop it, or change `port` in `config.toml` and use that number in the tunnel: `ssh -L 8000:127.0.0.1:<port> …` |
| `Address already in use` from `ssh` on your laptop | Port 8000 is taken there. Use another, such as `ssh -L 8080:127.0.0.1:8000 you@kali-box`, and open http://localhost:8080 |
| The page won't load, or says *Couldn't reach RunBook* | The tunnel has dropped or RunBook has stopped. Check that `run.sh` is still running, then open the tunnel again |
| `setup.sh` says packages are *not available from your apt sources* | Check that `/etc/apt/sources.list` uses `kali-rolling`, then run `sudo apt update` and `bash setup.sh` again |
| `git pull` says local changes would be overwritten | You've edited one of RunBook's files. `git status` shows which. `git stash` puts the changes aside, and `git stash pop` brings them back after the pull |

### A tool won't run

| What you see | What to do |
|---|---|
| *isn't installed*, in red | Install it from **Tool check**, or run `bash setup.sh` |
| Nmap UDP or a SYN scan is blocked | Run `bash setup.sh --nmap-caps`. You may need it again after an nmap update |
| *Not in scope* | Add the target under **Edit engagement**. A hostname never matches an IP entry, and a URL entry doesn't allow port scans. [How scope works](#how-scope-matching-works) |
| *Engagement hasn't started* or *Engagement ended* | Check the dates under **Edit engagement** |
| An infrastructure tool isn't there, or says to run Nmap first | Run Nmap with service detection on, and *All ports* if services may be on unusual ports. For SNMP, IPMI, NTP, IKE and DNS, run **Nmap UDP** |
| No wordlists in Feroxbuster or ffuf | Install SecLists from Tool check, or add your own folder to `wordlist_dirs` in `config.toml` |
| A CMS scanner is listed as *Not detected* | Run WhatWeb or httpx on the site first |
| Httpx screenshots are blocked | Install Chromium from Tool check |

### The results look wrong

| What you see | What to do |
|---|---|
| *Parse failed: check raw output* | The tool ran, but RunBook couldn't read its output. Open the raw files on the job's page. Tool check may show that the tool's options have changed |
| Nuclei finds nothing at all | Check its raw output, then run `nuclei -update-templates` in case the templates are missing |
| WPScan reports no known vulnerabilities | It needs an API token for those. [How to add one](#notes-on-the-tools) |
| Results are full of blocks and errors | wafw00f may have found a WAF. Choose a lower request rate in the tool's options |
| No browser notifications | Turn them on with the bell, and open RunBook at `http://localhost`, not an IP address |

---

## User guide

### 1. Create an engagement

Select **New engagement**. Give it a name and dates, choose the type, and put the targets from the statement of work in **Scope / Targets**, one per line. **Upload .txt** adds them from a file.

![The New engagement form](docs/screenshots/new-engagement.png)

- **Web application** offers the discovery and web tools.
- **External infrastructure** adds the infrastructure tools, and only offers web tools for web services that Nmap or httpx find, or URLs in scope.
- **Upstream proxy** sends the web tools' traffic through Burp. Nmap can't use a proxy.

What you put in the scope decides what can be tested:

| Scope entry | Allows |
|---|---|
| `https://app.example.com/shop` | That URL and the paths beneath it. No port scans. [Two tools can go further](#how-scope-matching-works) |
| `app.example.com` | Port scans of the host, and any web service on it |
| `203.0.113.10` or `203.0.113.0/28` | Port scans of those IPs, and any web service on them |
| `203.0.113.10-20` | The same, for each address in the range. It's saved as the networks that cover exactly it |

RunBook checks every job against the scope and the dates, and refuses anything outside them. To see how it treats a target, type it in *Check a target against scope* on the Run tab.

### 2. Find your way around

The first page lists your engagements, with what's running and what still needs rating. The **⋯** menu has Edit, the activity log, the evidence zip and Delete.

![The engagements list](docs/screenshots/engagements.png)

Open one and you get six tabs:

| Tab | What it's for |
|---|---|
| **Run** | Every tool, in sections. Click a section to open it, or type in *Filter tools* |
| **Jobs** | The running job's output, the queue and the history |
| **Services** | What Nmap and httpx found, with a shortcut to run a tool on each one |
| **Map** | Hosts and open ports as a diagram you can download |
| **Screenshots** | A picture of each web service, if you turned on screenshots in httpx |
| **Findings** | Every issue, to rate, triage and export |

### 3. Run Nmap, then the other tools

Start in **Discovery**. What it finds becomes targets for the other tools.

1. Run **Nmap** on a hostname or IP. On infrastructure tests, run **Nmap UDP** too.
2. Run **httpx** on the same host to confirm which services answer HTTP.
3. Run **wafw00f** and **WhatWeb** on each web target. If there's a WAF, RunBook warns you on the heavier tools.
4. Run the rest. Run **Katana** before **Web checks**, which also tests the pages Katana found.

Web tools are in five stages, from *Identify* to *CMS*. The order is only a suggestion.

To test one target, choose it in the tool's menu, check the options and the command, then press **Run**. To test them all, press **Run on all** next to it: it lists every target first, and you can untick any you don't want.

![Nikto open, with its options, the exact command and a warning about a WAF](docs/screenshots/tool.png)

- The command shown is exactly what runs.
- Every tool starts with gentle settings: low request rates, and without its riskiest checks. Choose faster or fuller options when the engagement allows it. The TCP port scan is the exception: it uses Nmap's normal timing, because polite timing takes hours on hosts that drop packets.
- A ✓ in the target menu marks targets the tool has finished on. *run on 1 of 6* opens the last job.

### 4. Test infrastructure services

On an External infrastructure engagement, the tools are grouped by the kind of service Nmap found. Sections with nothing to test are listed at the bottom.

![The infrastructure sections after an Nmap scan](docs/screenshots/infrastructure.png)

When a tool has two or more targets, **Run on all** appears next to Run. It lists every target and option first, and nothing starts until you confirm.

![The Run on all confirmation, listing targets, options and login](docs/screenshots/run-on-all.png)

To check everything at once, open **All services** and run **Nuclei (network)** on *All discovered non-web services*.

### 5. Watch the jobs

Output appears at the bottom of the page as the tool prints it. Drag its top edge to resize it, or press **Minimise**.

![A running job in the terminal at the bottom of the page](docs/screenshots/terminal.png)

Several jobs run at once across different hosts (three by default; change it with the **Run up to N jobs at once** control on the Jobs tab), and the rest wait in the queue. The **Jobs** tab shows them all. **Remove** takes a job off the queue, and **Run again…** in the history opens the tool with the same target and options.

![The Jobs tab, with a running job and two in the queue](docs/screenshots/jobs.png)

**Stop** ends the running job. **Stop everything**, on every page, stops every running job and clears the queue. The bell in the top bar turns on browser notifications, so you don't have to watch.

### 6. See what was found

**Services** lists every open port. *Run a tool on it* opens the Run tab with that tool and service chosen. A `!` or *check result* means a tool ran but tested nothing, or only part: read its output.

![The Services tab, with tools to run on each web service](docs/screenshots/services.png)

**Map** shows the same thing as a diagram. Click a host or port for its details, or download it for your report.

![The Map tab, with three hosts and their open ports](docs/screenshots/map.png)

### 7. Rate and triage the findings

**Findings** puts the worst issues first. When several tools report the same issue, it's shown once with a link to each tool's evidence.

![The Findings tab](docs/screenshots/findings.png)

1. Open a finding to read the tool's output, and check it against the raw file under *Evidence*.
2. Set its **severity**. Many start as *Unrated*, because the tool doesn't rate them.
3. Set its **triage** state: confirmed, false positive or needs manual check.
4. Add **notes** for the report.

Changes save straight away. Tick several findings to change them together. *Info* findings are hidden until you select **Info**.

### 8. Test as a logged-in user

Select **Authentication** next to the scope, then **Add profile**. Paste the session headers, or a whole request copied from Burp, and a page that shows whether you're logged in.

![The Add profile form](docs/screenshots/authentication.png)

Then choose the profile in a web tool's **Authentication** menu. It always starts at *None*, so a tool never runs logged in unless you choose it. Put paths such as `/logout` in *Never request these paths*, and check the warning on tools that can't skip them.

RunBook hides the session values in commands, logs and findings. The tools' own output files can still contain them, so check those before you share evidence. [More about authentication](#authentication-profiles)

### 9. Export

Use the **Export** menu on the Findings tab:

- **Evidence zip**: findings, jobs, the activity log and all raw evidence, with SHA-256 checksums
- **Zip without raw evidence**: the same, but smaller
- **CSV, JSON or Markdown**: the findings on their own. To copy one issue into a report, open it and select **Copy as Markdown**

### 10. Back up

RunBook's data exists only on the Kali box. Open **Settings** (the cog in the top bar), select **Manage backups**, then **Create backup**, and download a copy to keep somewhere else.

![The Backups page](docs/screenshots/backups.png)

To move to a new box, install RunBook there, upload the backup on the Backups page and select **Restore…**. [More about backups](#backups)

---

## Tools and the services they cover

RunBook has 58 tools. Infrastructure tools are offered for the services Nmap **identifies**, on any port: SSH on port 2222 is found just as well as on 22. The ports below are only the usual ones. A few tools that Nmap labels only by port (Elasticsearch and CouchDB answer over HTTP, so Nmap calls them `http`) are also offered by their well-known port number.

### Discovery

| Tool | Runs on | What it does |
|---|---|---|
| Nmap | Hostnames, IPs and networks | TCP ports, service versions and Nmap's default scripts |
| Nmap UDP | Hostnames, IPs and networks (infrastructure only) | UDP services such as DNS, SNMP, NTP and IKE |
| httpx | Hostnames, IPs and networks | Which services answer HTTP, with status, title, technologies and optional screenshots |
| subfinder | Hostnames and IPs, but only useful on domains | Subdomains from public sources, without touching the target |

### Web

All of these run on web targets, and all can go through Burp. *Login* means the tool can use an [authentication profile](#authentication-profiles).

| Section | Tool | Login | What it does |
|---|---|---|---|
| 1 Identify | wafw00f | | Detects a web application firewall |
| | WhatWeb | Yes | Technologies, versions and CMS |
| 2 Content | Katana | Yes | Crawls pages, parameters, forms and JavaScript files |
| | Feroxbuster | Yes | Finds hidden files and folders with a wordlist, following folders |
| | ffuf | Yes | Finds hidden files and folders with a wordlist |
| 3 Configuration | Web checks | Yes | Cookies, CORS, HTTP methods, HTTPS redirect, Host header and security.txt |
| | shcheck | Yes | Missing and weak security headers |
| | testssl.sh | | Protocols, ciphers, certificate and TLS vulnerabilities |
| 4 Vulnerabilities | Nikto | Yes | Risky files, misconfigurations and outdated software |
| | Nuclei | Yes | Known vulnerabilities and exposures, from templates |
| 5 CMS | WPScan | Yes | WordPress, where it was detected |
| | droopescan | | Drupal, SilverStripe and Moodle, where detected |
| | JoomScan | | Joomla, where it was detected |

### Infrastructure

RDP, VNC, Telnet, SMTP, FTP, LDAP, NTP, IPMI, SIP, printers and the databases use Nmap's scripts (Elasticsearch adds `-sV` and a small script of RunBook's own, `tools/nse/runbook-http-root.nse`, which reads the banner at `/`, and MSSQL uses another, `runbook-sql-browser.nse`, to list the instances SQL Browser knows). SNMP uses `snmp-check`, Mail DNS records uses `dig`, Rsync uses the `rsync` client (its module listing is reliable where Nmap's `rsync-list-modules` script fails against a current rsyncd), and the rest use the tool they're named after.

An IPv6 target (an address like `2001:db8::10`, or a `host:port` service on one) is scanned with `nmap -6`; the Nmap-based modules add it automatically.

| Section | Tool | Nmap service names | Usual ports | What it checks |
|---|---|---|---|---|
| All services | Nuclei (network) | every identified non-web TCP service | any | Nuclei's network, JavaScript and TLS templates, on all of them or one |
| Remote access | ssh-audit | `ssh` | 22 | Key exchange, host keys, ciphers and MACs |
| | RDP | `ms-wbt-server` | 3389 | Encryption, NLA, NTLM info and known vulnerabilities |
| | NetExec RDP | `ms-wbt-server` | 3389 | A picture of the login screen, where NLA is off |
| | VNC | `vnc` | 5900 | Server info, desktop title and authentication bypass |
| | Telnet | `telnet` | 23 | NTLM info and encryption support |
| Mail | SMTP | `smtp`, `smtps`, `submission` | 25, 465, 587 | Extensions, STARTTLS, open relay and user enumeration |
| | IMAP / POP3 | `imap`, `imaps`, `pop3`, `pop3s` | 110, 143, 993, 995 | Capabilities, STARTTLS/STLS, plaintext login and NTLM info |
| | Mail DNS records | none: uses the domains in scope | – | MX, SPF, DMARC and DKIM records |
| TLS services | testssl.sh | any identified service using TLS, or that can switch to it: mail, FTP, LDAP, XMPP, NNTP, PostgreSQL and MySQL | 21, 25, 110, 143, 389, 465, 587, 636, 993, 995 | Protocols, ciphers, certificate and TLS vulnerabilities |
| Databases | MSSQL | `ms-sql-s`, `ms-sql-m` | 1433, 1434/udp | Server and NTLM info, empty passwords and the admin connection (DAC). On SQL Browser (UDP): the server's instances and their ports |
| | MySQL | `mysql` | 3306 | Server info, empty passwords, users and CVE-2012-2122 |
| | PostgreSQL | `postgresql` | 5432 | Version, TLS certificate and ciphers |
| | MongoDB | `mongodb`, `mongod` | 27017 | Server info, and databases listed without a login |
| | Redis | `redis` | 6379 | Server info and access without a login |
| | Memcached | `memcached`, `memcache` | 11211 | Server statistics, and access without a login |
| | CouchDB | `couchdb` | 5984 | Server stats, and databases listed without a login |
| | Elasticsearch | `elasticsearch` | 9200 | A REST API reachable without a login, and its version |
| | Oracle TNS | `oracle-tns` | 1521 | TNS listener version, and optional SID guessing |
| | Cassandra | `cassandra` | 9042, 9160 | Cluster info and unauthenticated Thrift access |
| Containers & orchestration | Container APIs | `docker`, `etcd`, `kubernetes` | 2375, 2376, 2379, 6443, 10250 | Exposure of Docker, Kubernetes and etcd control planes (safe read-only probe) |
| Management | SNMP | `snmp` | 161/udp | System info, users, processes, interfaces and software |
| | SNMP community sweep | `snmp` | 161/udp | Community-string sweep (snmp-brute) and SNMPv3 engine info |
| | IPMI | `ipmi`, `asf-rmcp` | 623/udp | Version and the cipher zero authentication bypass |
| | NetExec WinRM | `winrm`, `wsman`, `wsmans` | 5985, 5986 | Service detection and null-session check |
| VoIP | SIP | `sip`, `sips` | 5060/udp | The service's presence and the SIP methods it accepts |
| Printers | Printer | `jetdirect`, `printer`, `ipp`, `lpd` | 9100, 515, 631 | An exposed print service and its banner |
| Name and time | DNS (dnsrecon) | `domain` | 53, 53/udp | A domain's records on that server, zone transfers and DNSSEC zone walking |
| | NTP | `ntp` | 123/udp | Server info and monlist amplification |
| | NetBIOS name service | `netbios-ns` | 137/udp | NetBIOS name, workgroup/domain and MAC address (nbstat) |
| | mDNS / DNS-SD | `mdns`, `zeroconf` | 5353/udp | Services an exposed mDNS responder advertises |
| VPN | ike-scan | `isakmp` | 500/udp | IKEv1 main and aggressive mode, IKEv2 detection, and fingerprinting |
| | VPN appliance | `openvpn`, `pptp`, `l2tp` | 1194, 1723, 4433, 10443 | SSL-VPN gateway fingerprinting (Fortinet/Pulse/Citrix/…) and OpenVPN/PPTP/L2TP detection |
| File sharing | SMB (enum4linux-ng) | `microsoft-ds`, `netbios-ssn` | 139, 445 | Shares, users, groups, password policy and OS info |
| | NetExec SMB | `microsoft-ds`, `netbios-ssn` | 139, 445 | Null sessions and known vulnerabilities |
| | FTP | `ftp`, `ftps` | 21, 990 | Anonymous login, banner, bounce and a known CVE. The backdoor checks, which try to exploit the server, are off unless you turn them on and confirm |
| | NetExec FTP | `ftp`, `ftps` | 21, 990 | Anonymous login |
| | NetExec NFS | `nfs`, `rpcbind` | 111, 2049 | Shares and root escape |
| | rpcbind / portmapper | `rpcbind`, `portmapper`, `sunrpc` | 111 | The ONC-RPC programs a portmapper advertises (rpcinfo) |
| | TFTP | `tftp` | 69/udp | A reachable TFTP service and readable common files (tftp-enum) |
| | Rsync | `rsync` | 873 | Shared folders |
| Directory | LDAP | `ldap`, `ldapssl`, `globalcatldap`, `globalcatldapssl` | 389, 636, 3268, 3269 | Root DSE and anonymous search |

Services on `/udp` ports are only found by **Nmap UDP**. Its default is the top 20 UDP ports, which covers DNS, NTP, SNMP and IKE. For IPMI, choose *Common UDP services*.

DNS (dnsrecon) also needs a domain: add it to the scope as a hostname, then choose it in the tool's *Domain* option.

Some of the checks in the last column are off until you choose a fuller option, such as SMTP user enumeration or listing MongoDB's databases.

---

## Reference

- [Settings (config.toml)](#settings-configtoml) · [What setup.sh does](#what-setupsh-does) · [Tool check in detail](#tool-check-in-detail) · [Installing missing tools](#installing-missing-tools) · [UDP and SYN scans](#udp-and-syn-scans)
- [How jobs run](#how-jobs-run) · [Engagement types](#engagement-types) · [How scope matching works](#how-scope-matching-works)
- [Pages in detail](#pages-in-detail) · [Infrastructure sections](#infrastructure-sections) · [Web sections](#web-sections) · [Service targets and "Run on all"](#service-targets-and-run-on-all)
- [Authentication profiles](#authentication-profiles) · [Merged findings](#merged-findings) · [Severity ratings](#severity-ratings)
- [The browser tab's title](#the-browser-tabs-title) · [Notifications](#notifications)
- [Exporting](#exporting) · [Evidence folders](#evidence-folders) · [Backups](#backups)
- [Notes on the tools](#notes-on-the-tools)

### Settings (config.toml)

`setup.sh` creates `config.toml` from `config.example.toml`. Edit `config.toml`, then restart RunBook. Relative paths start from RunBook's folder.

| Setting | Default | What it does |
|---|---|---|
| `bind` | `127.0.0.1` | The address RunBook listens on. Leave it on localhost |
| `port` | `8000` | The port RunBook listens on |
| `results_dir` | `results` | Where raw evidence is saved. You can also set a folder for one engagement |
| `logs_dir` | `logs` | RunBook's own logs, such as tool installs |
| `database` | `runbook.db` | Engagements, jobs, findings and the activity log |
| `backup_dir` | `backups` | Where backups are saved |
| `backup_keep` | `10` | How many backups to keep |
| `max_concurrent_jobs` | `3` | How many jobs run at once, across different hosts. The boot default; change it live with the **Run up to N jobs at once** control on the Jobs tab or in **Settings** (that choice is saved and takes precedence). Jobs on the same target name or address take turns, and a Nuclei (network) sweep always runs on its own |
| `wordlist_dirs` | SecLists' Web-Content, `dirb` and `dirbuster` | Folders searched for `.txt` wordlists. Folders inside them aren't searched |

To use a different file, start RunBook with `RUNBOOK_CONFIG=/path/to/file.toml ./run.sh`.

### What setup.sh does

1. installs Python's venv support (`python3-venv`), which a fresh Kali doesn't include
2. creates the `.venv` virtual environment and installs RunBook's Python packages. A broken `.venv` left by an earlier failed attempt is detected and rebuilt.
3. creates `config.toml` from `config.example.toml`, if there isn't one
4. checks for every testing tool and, after one confirmation, installs the missing ones with apt: `nmap httpx-toolkit katana whatweb wafw00f testssl.sh nikto nuclei feroxbuster ffuf ssh-audit bind9-dnsutils chromium seclists pipx wpscan joomscan subfinder snmpcheck enum4linux-ng netexec ike-scan dnsrecon rsync`. It then installs shcheck and droopescan with pipx and downloads Nuclei's templates.
5. offers to give nmap raw socket capabilities, so Nmap UDP and SYN scans run without sudo (see [UDP and SYN scans](#udp-and-syn-scans))
6. offers to add the optional sudo rule that lets the Tool check page install tools later (see [Installing missing tools](#installing-missing-tools)). If you added the rule with an older RunBook, it offers to update it so it covers the newer tools.
7. checks that RunBook starts and its tools load. With `--tests`, it runs the whole test suite instead. Neither touches the network or any target

Running it again skips what's already done, including RunBook's Python packages if they haven't changed. With `--no-tools` it doesn't use sudo unless Python's venv support is missing.

If something can't be installed, for example a package your apt sources don't have, it carries on and lists it as a warning at the end. RunBook is tested on Python 3.14, the current Kali version.

### Tool check in detail

For each program it shows:

- **Installed:** the installed version, and where it is on PATH.
- **Options RunBook uses:** RunBook runs the program's help command and looks for every option it passes. *Not found* usually means the option was renamed or removed in your version, so that tool's command may fail until its module is updated. It says which tool is affected.
- **Install:** for a tool that's missing, an Install button (see [Installing missing tools](#installing-missing-tools)), or the command to run in a terminal.

There's also an **Environment** section: whether the results folder is writable, how many wordlists each wordlist folder has, whether RunBook is running as root, whether Chromium is installed (for httpx screenshots and Katana's headless mode), and whether Nmap SYN and UDP scans are available. If they aren't, it has a **Set capabilities** button.

### Installing missing tools

RunBook runs as your normal user, so it can't install packages by itself. When you run `setup.sh` in a terminal, it asks whether RunBook may install missing tools. If you answer yes, it adds `/etc/sudoers.d/runbook-installs`, a sudo rule that lets your user run these commands without a password, and no others:

- `apt-get update`
- `apt-get install -y` followed by one of: `nmap httpx-toolkit katana wafw00f whatweb testssl.sh nikto nuclei feroxbuster ffuf ssh-audit bind9-dnsutils chromium seclists pipx wpscan joomscan subfinder snmpcheck enum4linux-ng netexec ike-scan dnsrecon rsync`
- `setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip` on the nmap program, exactly, for the Set capabilities button

**Running nmap as root is a separate choice, and off by default.** `setup.sh` asks about it after the rule, and `--sudo-nmap` adds it without asking. It lets your user run `nmap` with **any** options as root, which RunBook uses for UDP and SYN scans when nmap's capabilities aren't set.

> **Think before adding it.** Nmap can run scripts, so being allowed to run it as root with any options amounts to full root access without a password, for anything running as your user. `bash setup.sh --nmap-caps` gives the same scans without it. If an older RunBook put `nmap` in your rule, `bash setup.sh` warns you, and `bash setup.sh --sudo-rule` takes it out.


A rule added by an older RunBook doesn't include the newer packages or the `setcap` command; run `bash setup.sh --sudo-rule` to update it.

With the rule in place, each missing tool on the Tool check page has an **Install** button, and so does SecLists if its wordlists are missing. The install runs in the background, one at a time, with its output shown on the page. It's saved to `logs/installs/` (RunBook's own logs, kept apart from client evidence) and recorded on the App activity page. The page only ever installs those packages. shcheck and droopescan are the exception: they aren't Kali packages, so their Install buttons use pipx as your user, which needs no sudo (`pipx install shcheck`, and `pipx install droopescan` followed by `pipx inject droopescan zombie-imp setuptools`; see [the droopescan notes](#notes-on-the-tools)). If pipx itself is missing, the page offers to install it first.

Without the rule, the page shows the `sudo apt install` command to copy into a terminal instead. To remove the rule later:

```bash
sudo rm /etc/sudoers.d/runbook-installs
```

### UDP and SYN scans

UDP (`-sU`) and SYN (`-sS`) scans need raw sockets, which normally means root. The better way is to give the nmap program just the network capabilities it needs. **Current Kali already does**, so there's usually nothing to do: its `/usr/bin/nmap` is a script that starts `/usr/lib/nmap/nmap`, which has them. Only a minimal system without the `libcap2-bin` package misses out.

RunBook finds out by trying a UDP scan of one port on this machine. If that fails, `setup.sh` offers to set the capabilities, and Tool check has a **Set capabilities** button. By hand, on a system where `/usr/bin/nmap` is the program itself:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap
```

RunBook adds `--privileged` to UDP and SYN scans, which tells Nmap to use the capabilities: without it, Nmap refuses these scans for a normal user even when it has them.

- This gives nmap raw network access, not root: it can't read other users' files or change the system. Any user on the machine can then send raw packets with nmap, which is fine on a single-user Kali box.
- **Updating nmap can remove the capabilities**, because the update replaces the file. Tool check then shows *not available*; use **Set capabilities** again.
- Without the capabilities, RunBook runs these scans with `sudo nmap` if your [sudo rule](#installing-missing-tools) includes nmap (`--sudo-nmap`, which amounts to full root). The command shown starts with `sudo -n nmap`. Without either, the Nmap UDP panel and a SYN scan in the Nmap panel say why, and Run is disabled. TCP connect scans always work.
- The Set capabilities button needs the sudo rule. Without the rule, the page shows the command to run in a terminal.

### How jobs run

- **One panel per tool.** Each panel has dropdowns for its options and shows the exact command that will run. The preview and the real command come from the same function, so they always match. Only values from the dropdowns are accepted, and commands never pass through a shell.
- **Jobs run in parallel across hosts.** Up to three at once by default; set it live with the **Run up to N jobs at once** control on the Jobs tab (saved across restarts). Two jobs never run at once on the same machine, whatever the limit: a network and an address inside it take turns, and RunBook looks host names up, so so do a name and its address, or two names that resolve to one address (which includes sites that share a CDN or load balancer). A name that can't be looked up is compared as typed. A Nuclei (network) sweep always runs on its own, and nothing queued after it starts first. Further jobs wait in the queue. Jobs keep running if you close the browser or lose the tunnel. **Stop** ends a running job, along with anything the tool started, and **Stop everything** stops them all and clears the queue. If you take a target out of scope or change the dates so that today falls outside them, the jobs running against it are stopped, and each says why. RunBook checks this when you save the engagement and once a minute after that.
- **One at a time.** Starting RunBook a second time with the same database is refused, and the first one's scans carry on.
- **Time limit.** *Settings → Time limit* stops any job that runs for longer than you choose. It's off by default.
- **Clean shutdown.** Stopping RunBook stops the running scan too, so a tool doesn't carry on hitting the client after the portal is gone. A single Ctrl+C exits even with a browser watching live output. If RunBook is restarted while a scan was running — say after a crash — and that scan's process is still alive, it's stopped on the next start and the job is marked interrupted, so there's no orphaned scan you can't reach from the UI. Jobs that were still queued don't start by themselves: every page asks whether to run or remove them, because the time agreed with the client may have passed.
- **Faults stop the scan.** If RunBook can't save a job's output (a full disk, for example), it stops the tool and marks the job failed. A job isn't started with less than 200 MB free.
- **Live output** with terminal colours, streamed as the tool prints it.
- **Missing tools are flagged.** If a module's tool isn't installed, its panel says so in red, with a link to install it from Tool check, and Run is disabled until it's installed. The options and command preview still show, so you can see what would run.
- **No false "clean".** If a parser can't read a tool's output, the job says *Parse failed: check raw output*. A tool that stops before it has finished (at its own time limit, after too many errors, or cut off part way) is marked *Partial: … results may be incomplete*, the same way a job you stop early is. If it tested nothing, such as Nmap with a name that doesn't resolve a target that blocks every request, a site that only answers with an error page, or a NetExec check that couldn't log in, the job says so. Only a job whose results were read in full counts as finished: the others say *check result* and don't get a tick. This depends on what each tool reports, so read the raw output before you call something clean.
- **Burp support.** Set an upstream proxy on the engagement and httpx, Katana, wafw00f, WhatWeb, shcheck, Web checks, testssl.sh, Nikto, Nuclei, Feroxbuster, ffuf, WPScan, droopescan and JoomScan send their traffic through it. Nmap can't use a proxy, and its panel says so.

### Engagement types

Choose the type when you create the engagement. Tools are grouped on the Run tab:

| Type | Groups shown | Web tools are offered |
|---|---|---|
| Web application | Discovery, Web | URLs in scope, `http://` and `https://` on each in-scope hostname and IP, and in-scope web services Nmap or httpx find |
| External infrastructure | Discovery, Infrastructure, Web | URLs in scope, and in-scope web services Nmap or httpx find. Nothing is guessed: no `http://` or `https://` on in-scope hostnames and IPs |

- Which tools are in each group: see [Tools and the services they cover](#tools-and-the-services-they-cover).
- On an External infrastructure engagement with no URLs in scope, the Web group shows *Run Nmap first. Web tools appear here once web services are found.* until Nmap finds an in-scope web service. The panels appear by themselves when the Nmap job finishes. A URL you add to scope (for example a virtual host such as `https://portal.example.com`, which a scan of its IP won't find) is offered to the web tools straight away.
- The server refuses a tool that isn't in the engagement's type, when the job is queued and again when it's due to start.
- You can change the type later under **Edit engagement**. Jobs, findings and discovered services are kept; only the tools offered change. A queued job that no longer fits the new type (or whose target is no longer offered) is refused when it's due to start. The change is recorded in the activity log.
- Engagements created before types existed are Web application engagements.

### How scope matching works

| Scope entry | Allows |
|---|---|
| `https://app.example.com/shop` | That URL and paths beneath it, on the same scheme and port. **Not** port scanning the host. See the warning below. |
| `app.example.com` | Port scanning the host, and any URL on it, on any port |
| `203.0.113.10` | Port scanning that IP, and any URL on it |
| `203.0.113.0/28` | IPs and smaller networks inside it, and URLs on those IPs |
| `203.0.113.10-20` | Saved as the addresses and networks that cover exactly that range |

> **RunBook checks the target, not every request a tool makes.** These can still go outside the scope:
>
> - WhatWeb, shcheck and wafw00f follow a redirect to another host unless you choose not to in their options. WhatWeb and shcheck send an authentication profile's headers there too. droopescan and JoomScan follow redirects whatever you choose, and so do some of Nuclei's templates. Katana and WPScan made a few requests to the other host in RunBook's checks too.
> - Feroxbuster follows links to other paths on the same host, even when the scope is one path.
> - Nuclei requests the site's root, and **connects to other ports on the host**, such as 21, 22, 25, 3306 and 6379, even when the scope is one URL.
> - Nikto requests the site's root once, and its path traversal tests climb out of the path you gave it.
> - httpx follows redirects anywhere with *Follow all*, and its screenshots load whatever the page loads.
>
> If a target redirects to another host, or only part of a host is in scope, check these tools' options first or leave them out.

An entry that could be read in two ways is refused. That covers `203.0.113.5/24` (one address, or 256?), `203.0.113.010` and `127.1`. A network larger than a /16, or a /48 for IPv6, has to be confirmed.

Job targets can also be a single service, `host:port` (for example `mail.example.com:25` or `[2001:db8::1]:22`), which is allowed by the same entries as its host. Scope entries themselves can't include a port: use a URL for a web service.

No DNS lookups are made, so a hostname never matches an IP entry. If port scanning is allowed, add the hostname as well as the URL.

### Pages in detail

- **Engagements list.** Each engagement shows its dates, the job running now, how many have run or are queued, and its issues by severity with how many are left to rate. Jobs and findings update by themselves. Engagements that have ended are in their own section, closed until you open it. The **⋯** menu has Edit, the activity log, the evidence zip and Delete.
- **Activity logs.** Each engagement has its own log of scope changes, jobs and triage changes, as an evidence trail. Search it, or pick one kind of action. The page shows the latest 1,000 entries and says so when there are more, with *Show all*. App-wide events (tool installs, deleted engagements, Stop everything) go to a separate **App activity** page, linked from the engagements list and the Tool check page, so one client's log never mentions another engagement.
- **Deleting an engagement.** Use **Delete…** in the engagement's **⋯** menu on the engagements list, or select **Edit engagement** and open *Delete engagement* at the bottom of the page. Either way, type the engagement's name to confirm. This removes its scope, jobs, findings, notes, discovered services and activity log from RunBook. Raw evidence on disk is **kept** unless you tick the box to delete it. Even then, only the job folders RunBook created are removed, never other files in the results folder. Deleting is refused while one of the engagement's jobs is queued or running. An "engagement deleted" entry is kept on the App activity page.
- **Light and dark mode.** By default RunBook follows your system setting. **Settings → Display mode** chooses System, Light or Dark, and your browser remembers the choice.

Each engagement has six tabs, which stay in view on its job, activity log and edit pages too, with a tab bar showing the number of jobs, services, findings and unrated findings, a dot when something arrived since you last looked, and a green dot on Jobs while a job runs:

- **Run**: the tools, in sections that start closed. Discovery starts open until Nmap has run.
  - **Sidebar.** Lists every section with its progress, such as *1/2*. Click one to open it and close the others. Type in *Filter tools* to find a tool by name; Enter opens the first match, and Escape clears it.
  - **Tools.** Click a section's name to open it and close the others. It shows every tool in it with its options, and the exact command. *Hide options* collapses a tool to one row with its state, target, *Run on all* and Run, and RunBook remembers it, in every engagement, until you press *Show options*. *Collapse tools* in a section's heading collapses all its tools until you next open the section. A collapsed tool still shows why it can't run and how many warnings it has, and pointing at Run shows the command.
  - **Not applicable.** Tools with nothing to test are listed on one line at the end of their section; click it for the reasons. They don't count towards progress.
  - **What's done.** A ✓ marks the targets a tool has finished on in its target menu, and its state, such as *run on 1 of 4*, opens the last of those jobs.
  - Your browser remembers which sections are open for each engagement. *Open all* and *Close all* are next to the scope; *Open all* opens every section with all its tools expanded, even ones you've hidden. The *Authentication* button opens the profiles.
  - On an infrastructure engagement, the Infrastructure group is split by kind of service (see [Infrastructure sections](#infrastructure-sections)). The Web group has five stages (see [Web sections](#web-sections)).
- **Jobs**: the running job's command and full output, the queue (*Remove* takes a waiting job off it, and never stops one that has started), and the history. Click a job's number for its own page: its findings, which you can rate and triage there, its output, the command, how long it took, its options and its raw files. *Run again…*, there and in the history, opens the tool with the same target and options for you to check; nothing runs until you press Run, and an authentication profile is never chosen for you. History shows the latest 10 (with *Show all*) and can be filtered by status. *Needs check* lists the checks that finished without a full result and haven't had one since. *Run these again* queues them with the same targets and options, after you confirm; each goes through the usual scope, date and tool checks. Ones that used a login, or that ask you to confirm, are listed for you to run from the Run tab.
- **The terminal** is docked at the bottom of every other tab. It opens when you press Run. *Minimise* shrinks it to one line showing the job, its running time and the queue, and it then stays that way for later jobs until you press *Show output*. When a job has finished, **✕** dismisses it until there's another one. Drag its top edge to resize it, or use the up and down arrow keys on it.
- **Services**: what Nmap and httpx found, grouped by host, with filters (TCP or UDP, in scope only, web only, identified only, and a search). *Run a tool on it* lists the tools that haven't run on that service yet first, and says how many have (*3 of 10 run*). Those that have are under *more…*, with a tick, or a `!` if the run tested nothing or only part. When a later, complete Nmap scan covers a port and doesn't find it open, the service is hidden and no longer offered to tools. *Show … no longer open* lists these, with the scan. If a host doesn't answer at all, nothing is hidden: the job says its services weren't checked. Each opens the Run tab with that tool and service selected; nothing runs until you press Run. Web services show their httpx screenshot.
- **Map**: in-scope hosts and their open ports as a spider diagram: the scope in the middle, hosts around it, and each host's ports around those. Ports are coloured by kind (web service, a service a RunBook tool handles, another identified service, or a dashed `?` guess), UDP links are dashed, and a red badge counts the findings on a port (leaving out *info* and false positives). Click a port for its details, tools and links to Services and Findings; click a host to focus on it (it fans its ports out and the rest fades). Hosts with more than 8 ports start collapsed on maps of four or more hosts: click one to open it. Filters: TCP, UDP, hide `?` guesses, only hosts with issues; *grouped by subnet* clusters hosts by /24 (or by domain for hostnames). Maps with more than 25 hosts start that way, as a grid of hosts; click one to see its ports. A map of more than 25 hosts opens at full size, from the top: drag or scroll to move, Ctrl with scroll (or + and −) to zoom, and ⤢ to see every host. Smaller maps fit the window: drag to pan, scroll to zoom. *Find a host* opens the one you type. Download the map as SVG or PNG for a report. It's drawn in the browser with no external libraries, so it works offline.
- **Screenshots**: the latest httpx screenshot of each web service, with filters by address, title and status.
- **Findings**: grouped by target, with the target that has the worst issue first, and the worst issues first within it. *Group by issue* lists each kind of issue once, with every place it affects. There are 100 issues to a page. Press `?` for the keyboard shortcuts, which move between issues and set their severity and triage state; the single-key ones can be turned off there. Set each issue's severity and triage state, and add notes. *Filter* by severity (*info* is hidden until you ask for it), triage state, retest state, tool and target, or search. *Merge duplicates* (on by default) shows the same issue from several tools or runs as one row. The filters and exports stay in view as you scroll, and so does the bar for setting the severity or triage state of everything you've ticked. When the matches run over more than one page, *Select all … that match these filters* takes in every one of them, and asks before changing them. Changes are saved straight away and recorded in the activity log. Rows stay where they are while you work, and are sorted again when you change a filter or reload the page. Filters are kept in the page address, so a filtered view survives a reload and can be bookmarked. The number on the tab counts merged issues, and *unrated* counts the ones left to rate, leaving out false positives.

### Infrastructure sections

On an External infrastructure engagement, the Infrastructure group shows one section per kind of service, each holding the tools that test it. The tool panels are the same as everywhere else, with the same targets, options, command preview and Run buttons.

- **What Nmap found.** Each section's header shows how many in-scope services Nmap found and on how many hosts. Open it for a pill for each port, such as `22/tcp ssh ×2`. Sections where Nmap found something come first. Databases and Management are marked *Open to the internet* when Nmap reached one.
- **What's been tested.** Each tool says whether it has run, and on how many of its targets (*✓ run on 2 of 3*). Each section shows how many of its tools have run (*1 of 2 tools run*, *Not run yet*, *✓ 2 of 2 tools run*), and the line above the sections gives the total. Only tools with something to test are counted. These update as jobs finish, without reloading the page or resetting the options you've chosen.
- **What Nmap didn't find.** Kinds of service Nmap found nothing for are listed in a dashed box at the end, with a hint to run Nmap UDP where that's how they're usually found. Untick *Hide what Nmap didn't find* (or press *Show them*) to show their sections and tools as well.
- **Found, but no tool yet.** If Nmap found services that no RunBook tool tests yet, such as a database, the section still appears, with a pointer to the Services tab for what Nmap's default scripts found.
- **Opening.** Click a section's name to open it, which closes the others, or to close it. Your browser remembers which are open, and whether to hide what Nmap didn't find.
- **Before Nmap.** Until Nmap finds an in-scope non-web service, the group says *Run Nmap first* (or that what Nmap found is out of scope), as the Web group does on infrastructure engagements, and the tools that test services are hidden. Tools that take the scope's own domains, such as Mail DNS records, are shown below the message. The sections appear by themselves when Nmap finishes.

**Nuclei (network)** has its own section, *All services*, above the others. It's offered *All N discovered non-web services*, which sweeps every identified non-web TCP service in one job, or any one of them. Each section the sweep covered shows a blue *Nuclei ✓* pill. A section with no dedicated RunBook tool (such as Databases or File sharing) shows what the sweep found on its services, most severe first, with a link to those findings. See [the Nuclei (network) notes](#notes-on-the-tools).

TLS services are found by testssl.sh's own rule (identified TLS or STARTTLS services that aren't web services), so a service can appear in two sections, such as SMTP with STARTTLS in Mail and in TLS services. A module chooses its section with `family` (see `modules/README.md`).

### Web sections

Web tools work like the infrastructure tools: each has its own target menu, **Run** for the target you chose, and **Run on all** for the whole list. They're in five stages: **Identify** (wafw00f, WhatWeb), **Content** (Katana, Feroxbuster, ffuf), **Configuration** (Web checks, shcheck, testssl.sh), **Vulnerabilities** (Nikto, Nuclei) and **CMS** (WPScan, droopescan, JoomScan). Discovery stays above them.

- **Targets.** The menu shows what httpx found on each target (status and title), with a ✓ on those the tool has finished on.
- **Run on all.** Lists the targets, each with a tick box, and the options. Untick any you don't want; nothing starts until you confirm. It queues one job per target, never with a login.
- **Not in Run on all.** Once httpx has checked them, targets that redirect to another target, didn't respond to HTTP or weren't checked move to the end of the menu, under this heading, with the reason. You can still choose one and press Run. On infrastructure engagements, targets that weren't checked stay in the list, because Nmap found them. A target that's in the scope as a URL, or that a web tool has finished on, is never left out.
- **What's been tested.** Each tool says how many of its targets it has run on, and a stage counts a tool as run once it has run on all of them. Targets left out of Run on all aren't counted.
- **CMS.** Says what was detected and by which tool, and shows the scanners for it, with the targets where it was found. Scanners whose CMS hasn't been detected are in a dashed *Not detected* box.

Everything updates as jobs finish, without reloading the page or resetting your options.

A module chooses its section with `web_family`; CMS scanners go in CMS automatically (see `modules/README.md`). On an External infrastructure engagement, all this appears by itself once Nmap finds an in-scope web service, or straight away if there's a URL in scope.

### Service targets and "Run on all"

Infrastructure tools work on the services Nmap has already found, so the scope is never rescanned:

- Each tool declares the Nmap service names it handles: ssh-audit takes `ssh`, SMTP takes `smtp`, `smtps` and `submission`. Its target list holds `host:port` for every in-scope service where Nmap **identified** one of those names with service detection (`-sV`). A name Nmap only guessed from the port number (shown with a `?` on the **Services** tab) isn't used (except by ike-scan, because Nmap rarely identifies VPN gateways), so SSH on port 2222 is offered and an unidentified port 22 isn't. Run Nmap with service detection on, and with the ports you need (*All ports* finds services on unusual ports).
- Until Nmap has found a matching service, the panel says to run Nmap, or Nmap UDP, first. UDP services are only offered to the tools that test UDP: SNMP, IPMI, NTP, ike-scan, DNS and MSSQL (for SQL Browser).
- A `host:port` target is in scope when its host is: a hostname, IP or network entry. A URL entry doesn't cover other services on the same host.
- On infrastructure engagements, testssl.sh gets a second panel under Infrastructure for non-web TLS services: ones Nmap saw TLS on (such as `imaps`, `smtps`), and plain-text protocols that can upgrade with STARTTLS (SMTP, submission, IMAP, POP3, FTP, LDAP, XMPP, NNTP, PostgreSQL, MySQL), run with `--starttls <protocol>`. Its Web panel keeps the `https://` services. Non-web traffic isn't sent through the engagement's proxy.
- When a panel has two or more discovered services, or a Discovery tool has two or more hosts or networks in scope, **Run on all N** appears next to Run, and the section's heading says how many of its tools can do it. It lists every target and the options first, and nothing is queued until you confirm. It then queues one job per service, which run under the same concurrency limit as any other jobs. Every target is checked first, and nothing is queued unless all pass. If the list of services changed since the page loaded, nothing is queued and you're asked to reload. Web tools have it too, with tick boxes (see [Web sections](#web-sections)). The activity log records it as "run on all".

### Authentication profiles

Web tools run unauthenticated unless you choose otherwise. To test as a logged-in user, add a profile with the **Authentication** button on the Run tab, then pick it in a tool's **Authentication** dropdown.

- **Always off by default.** Every panel's Authentication dropdown starts at *None (unauthenticated)*, including after a reload or a change of target. Your choice isn't remembered between runs, *Run on all* is always unauthenticated, and there's no setting for a default profile.
- **Applies to one in-scope URL.** A profile is offered to web tools on that URL and the paths beneath it, never for other hosts. A tool that follows a redirect to another host can still send it there: see [How scope matching works](#how-scope-matching-works).
- **How the session is kept:**
  - *RunBook sends these headers.* For sessions that last the whole scan: a session cookie, an API key or a long-lived bearer token. Paste the headers, one per line, or use *Paste a Burp request…* to copy the `Cookie`, `Authorization` and token headers out of a raw request.
  - *Burp keeps the session.* For tokens that refresh or rotate. RunBook adds no headers; a session handling rule in Burp (Settings → Sessions) logs back in and adds the session to traffic going through the engagement's proxy. This needs the engagement's proxy, and the rule's scope must cover the tools' traffic.
- **Logged-in check.** A page beneath the profile's URL and how to tell it's logged in: status 200 and containing some text (such as *Sign out*), status 200, or not redirecting to a login page. *Check session* (in the form, or on a saved profile) requests it with the headers and without, to show the headers are what logs it in. Saving a profile checks it straight away. The scope and the engagement's dates apply to this check like any other request: outside them, nothing is sent and RunBook says why.
- **Checks during jobs.** RunBook checks the session before the job starts, every 2, 5 or 10 minutes while it runs (or only before and after), and after it ends. The checks also keep idle-timeout sessions alive. Each check is shown in the live output and saved as `session-checks.jsonl`, and the job page lists them.
  - If the session isn't logged in when the job is due to start, the job is refused and the tool never runs.
  - If the page stops answering during or after the job, the job is marked as not fully checked: the target may be down, or blocking you.
  - If it expires during the job, the job says when (*Admin user's session expired between 18:13 and 18:18*), and either keeps running or is stopped, as the profile says. Findings that a tool reported after the last good check are marked *after session expired* (only for tools whose output gives a time for each result: Nuclei). The profile is marked *Session expired*, and jobs using it are refused until you update its values or check it again.
- **Never request these paths.** Paths such as `/logout` that would end the session or change data. Katana (`-cos`), Feroxbuster (`--dont-scan`) and Web checks honour them. ffuf, Nikto, Nuclei, WhatWeb, shcheck and WPScan can't skip paths, so their panels warn you when a profile lists some.
- **Which tools take a profile:** Katana, Feroxbuster, ffuf, Nuclei, Nikto (`-Add-header`), WhatWeb (`--header`), shcheck (`-a`), WPScan (`--cookie-string` and `--headers`) and Web checks. httpx, wafw00f, testssl.sh, droopescan, JoomScan and the infrastructure tools don't.
- **Values are secret:**
  - They're never shown again after saving; the profile list shows only cookie names and the last 4 characters of other values. Leave the box blank when editing to keep them.
  - Commands, the command preview, `command.txt`, the activity log and exports show placeholders such as `«Admin user: Cookie»`. RunBook only puts the real values in the command when it starts the tool.
  - The live output, `stdout.log`, `findings.json` and findings have the values replaced, including URL-encoded values and each cookie value or bearer token on its own.
  - Tools' own output files are evidence and are kept as the tools wrote them, so they can contain session values. The export's `README.txt` lists the authenticated jobs and says so, and `jobs.csv` has an *authentication* column.
  - Values are stored in RunBook's database on the Kali box, and while a job runs they're in the tool's command line, which other users of the machine could see with `ps`.
  - *Clear the header values when the engagement ends* (on by default) empties them the first time RunBook looks at the engagement after its end date. Deleting a profile or the engagement deletes the values too.
- **Recorded:** each job's profile is shown on the job page, in the jobs list and in `versions.txt`. Adding, editing, checking and deleting profiles are recorded in the activity log, without values.

### Merged findings

Several tools often report the same issue. With **Merge duplicates** on (the default), the Findings tab shows them as one issue. A merged issue shows how many sources it has and which tools they came from. Open it to see each source's tool, job, severity, triage state and output. The Evidence column links to each raw file.

Findings are merged when they're about the same host and port, and either:

- a rule recognises them as the same issue. The rules cover missing security headers (shcheck, Nuclei's `http-missing-security-headers`, Nikto, testssl.sh's HSTS check), headers that disclose software (shcheck, Nikto), TLS 1.0/1.1 and SSLv2/v3, expired and self-signed certificates (testssl.sh, Nuclei, Nmap), an exposed `.git` (Nmap, Nuclei, and `/.git` paths found by Feroxbuster, ffuf or Katana), the same sensitive path found by Feroxbuster, ffuf and Katana, directory listing of the same path (Nikto, Nuclei, WPScan), anonymous FTP (Nmap, FTP, NetExec FTP, Nuclei), SMB signing, SMBv1, null and guest sessions, and password policy (Nmap, NetExec, SMB, Nuclei), a cookie without its security flags (Web checks, Nikto, by cookie name), TRACE enabled (Web checks, Nikto) and a reflected Host header (Web checks, Nuclei's `host-header-injection`). The rules are in `app/merge.py`.
- or they're a repeat: the same tool, title and detail apart from times, as when you run a tool again. Different findings that only share a title stay separate.

For FTP and SMB, a hostname and its address count as one host when Nmap reported them together. Web and TLS issues stay separate, because one address can serve several sites.

Merging never deletes findings. Each source keeps its own severity, triage state, notes and evidence link, and turning *Merge duplicates* off shows them all again. A merged issue takes the highest severity its sources gave it, leaving out any marked false positive, unless you've rated it (see below). Setting its triage state or notes sets them on every source, and the activity log records each change. If its sources have different triage states, it shows *Mixed* until you set one. A triage filter shows a merged issue if any of its sources has that state.

### Severity ratings

Each tool's rating is the starting point. Many findings start as *unrated*, because the tool doesn't rate them or the rating depends on the application. Choose a severity on the **Findings** tab to set your own:

- Your rating is used everywhere: counts, sorting, filters, the map and exports. The finding shows what the tool said, with *Undo* to go back to it.
- The tool's rating is never changed. The CSV and JSON exports have it as `tool_severity`, next to yours in `severity`, and raw evidence stays as the tool wrote it.
- Rating a merged issue rates every source.

### Issue numbers and retesting

Each issue has a number, such as `RB-007`, shown on the Findings tab and in every export. It's given when the issue is first found, stays the same, and is never used again in that engagement.

- **Found again.** When a later run reports the same issue, the new finding takes your triage state, rating and notes, and the activity log lists the issues this happened to. *False positive* is only taken by the same tool reporting the same thing. A different finding on that issue stays *New*, the issue shows as *Mixed*, and the job says it needs triaging again.
- **Retest.** A confirmed issue has a retest state: *Not retested*, *Fixed* or *Still present*. You set it: RunBook never marks an issue fixed because a tool stopped reporting it. If a tool finds an issue you've marked fixed, it changes to *Still present*.
- Each change is recorded in the activity log with the old and new severity.

### The browser tab's title

While a job runs, every page's title starts with it, such as *● Nikto running*, so you can see it from another tab. If it ends while you're on another tab, the title says so (*✓ Nikto finished*) until you come back. Browsers slow pages down in the background, so this can lag by up to a minute.

### Notifications

Use the bell in the top bar to turn on browser notifications. Your browser asks for permission once. You can choose to be told about:

- each job that finishes, fails or is stopped (including a queued job that was refused when it was due to start), with its summary
- jobs that find critical or high findings: these stay on screen until you dismiss them, and clicking one opens those findings
- the queue being empty, after the last job ends

Notifications appear while a RunBook tab is open in the browser, including in the background. If several RunBook tabs are open, only one of them shows each notification. The settings are kept in your browser. Browsers only allow notifications on `https://` or `http://localhost`, so open RunBook through the SSH tunnel at `http://localhost:8000`. If you've blocked notifications for the site, allow them in the browser's site settings and reload the page.

### Exporting

The **Export** menu at the top of the **Findings** tab exports the whole engagement, whatever filters are set. Exports always merge duplicates and list every source.

- **Evidence zip**: everything in one file, named `<engagement>-<id>-export-<time>.zip`:
  - `README.txt` describes what's inside.
  - `engagement.json` has the engagement's dates and scope.
  - `findings/issues.csv` has one row per issue.
  - `findings/findings.csv` has one row per finding, with the issue it's merged into.
  - `findings/findings.json` has the issues with every source finding.
  - `findings/findings.md` has the issues as Markdown.
  - `jobs.csv` lists every job's tool, target, exact command, status and evidence folder.
  - `activity.csv` is the activity log.
  - `evidence/<tool>/<job>/` holds each job's raw evidence, unmodified.
  - `SHA256SUMS` has the SHA-256 of every other file. Check the files with `sha256sum -c SHA256SUMS`.

  The activity log records each export with the SHA-256 of `SHA256SUMS` itself, so you can show later that an export hasn't changed. Only files inside RunBook's job folders are exported, and links are never followed. A link is listed in `evidence/SKIPPED.txt` instead. If a job is still running, `README.txt` says its evidence may be incomplete.
- **Zip without raw evidence**: the same zip without `evidence/`. Use it when the raw files are too large to send.
- **Issues CSV**, **Findings CSV** and **Findings JSON**: the same files as in the zip. In the CSVs, a cell that starts with `=`, `+`, `-` or `@` (also after spaces), or with a tab or line break, gets a leading `'`, so a spreadsheet doesn't run tool output as a formula.
- **Markdown**: every issue except false positives and *info* (add `?info=1` to the address to include *info*). Each issue has its severity, triage state, affected targets, sources, references (CVE, CWE, CVSS) and notes, then each source's output in a code block. The most severe come first, each with its [number](#issue-numbers-and-retesting).
- **Markdown, grouped by issue**: the same, with each kind of issue once and a table of every place it affects.
- **Copy as Markdown**: in an issue's details, this copies just that issue in the same format, ready to paste into a report.

### Evidence folders

```
results/<engagement>-<id>/<module>/<YYYY-MM-DD_HHMMSS>_job<id>/
  command.txt     the exact command that ran
  versions.txt    tool version, SHA-256 of any wordlist used, and the authentication profile, if any
  session-checks.jsonl  the logged-in checks, for jobs run with an authentication profile
  stdout.log      full terminal output, timestamped, colour codes removed
  nmap.xml ...    the tool's own output files, unmodified
  findings.json   RunBook's parsed findings, kept separate from the raw output
```

Re-running a test always creates a new folder. You can set a different results folder per engagement, for example a folder where you already keep client evidence. Results, logs and the database are excluded from Git by `.gitignore`.

### Backups

Everything RunBook knows is in two places: its database (`runbook.db`) and the evidence folders. Open **Settings** (the cog in the top bar) and select **Manage backups** to save both in one zip. Settings warns you — and the cog shows a dot on every page — when the newest backup is more than 30 days old, or when you have an engagement and no backup yet.

- **What to back up.** *Database and evidence* (the default) saves the database and every job's evidence folder, wherever it is, including engagements with their own results folder. *Database only* is much smaller and saves everything except the raw evidence. The page shows roughly how big each will be.
- **Authentication values are left out** unless you tick the box. Session cookies, tokens and API keys are blanked in the backup's copy of the database, and those profiles come back as *Cleared* after a restore, so you enter them again. **Evidence files are copied as they are**, and tools can write session values in them, so treat a backup with evidence as sensitive either way. Tick it only if you want the zip to hold live client credentials.
- **While a job runs.** You can back up at any time. The database is copied with SQLite's backup API, so it's always consistent, but a running job's evidence folder may be incomplete. The page warns you, and the manifest records which jobs were queued or running.
- **What's in the zip:** `runbook.db`, `evidence/<job id>/...`, `manifest.json` (when, what kind, counts, each job's original evidence folder, and the SHA-256 of every file) and `SHA256SUMS` (check it with `sha256sum -c SHA256SUMS` after unzipping). Links in evidence folders are never followed.
- **Checking.** Every backup is checked as soon as it's made, and **Verify** checks it again: every file against its SHA-256, and the database with SQLite's integrity check.
- **Where they're kept.** In `backups/` next to RunBook, or the folder set by `backup_dir` in `config.toml`. The folder is readable only by you and excluded from Git. The newest 10 backups are kept (`backup_keep`), plus 3 *Before restore* backups; older ones are deleted when a new one is made. There are no automatic backups.
- **Keep a copy off the box.** A backup on the Kali box is lost with the box. **Download** copies one to your laptop through the SSH tunnel, or point `backup_dir` at an external or encrypted drive.
- **Uploading.** *Upload a backup* brings back one you downloaded, for example to restore it on a new Kali box. The file streams to disk with a progress bar and is checked completely before it's kept. If any check fails, it's deleted. It's refused if it would leave less than 512 MB free. Uploading never restores: use **Restore…** afterwards. Uploaded backups are marked *Uploaded* and kept until you delete them, and they don't count as your last backup on the engagements list. For very large backups, `scp` into the backups folder is faster; they're listed as soon as they're there.
- **Only from RunBook's own pages.** RunBook has no login, so creating, uploading, verifying, restoring and deleting backups are refused (403) when the browser says the request came from another site. This stops a web page open in the same browser from using the tunnel to upload and restore a backup. Requests from `curl` or scripts on the box, which send no `Origin` or `Sec-Fetch-Site` header, are allowed.
- Creating, uploading, restoring and deleting backups is recorded on the App activity page.

#### Restoring

**Restore…** first shows what was checked, how many engagements, jobs and findings there are now and in the backup, and where each engagement's evidence will go. Type `restore` to confirm.

- **Checked first.** If any file doesn't match its SHA-256, or the database fails its integrity check, nothing changes.
- **Not while jobs run.** A restore is refused while a job is queued or running. Stop it, or use Stop everything. The queue is paused during the restore, and new jobs are refused until it ends.
- **Undo.** Before anything changes, the current database is saved as a *Before restore* backup (database only, without authentication values). Restoring that undoes the restore.
- **The database is replaced** with the backup's. Jobs that were queued or running when the backup was made are marked stopped or failed, because they can't carry on.
- **Evidence goes back where it was.** Each job's evidence goes back to its original folder if that folder is in RunBook's results folder, or still exists and is writable. Otherwise, for example a USB drive that isn't mounted or a different machine, it goes under `results/restored-<time>/` and the engagement and its jobs are pointed at the new folder. The dialog shows which. A folder outside the results folder is never created, so nothing is written onto an empty mount point.
- **Evidence is never overwritten.** Files already there and identical are skipped, and missing ones are added. If a file exists with different content, the restore stops before changing anything and lists it. It also stops if a disk doesn't have room for the evidence.
- **Job folders are checked.** RunBook serves evidence from each job's folder, so after a restore any job whose folder isn't a RunBook job folder (`<time>_job<id>`, a full path) has it cleared. An edited backup can't point RunBook at other files on the box.
- A backup from an older RunBook is updated to the current database format after it's restored, as on startup.

### Notes on the tools

- **NetExec** (SMB, WinRM, RDP, FTP and NFS) runs with its own folder (`NXC_PATH`) inside the job's evidence folder, so nothing about the client goes in `~/.nxc`. That also means it doesn't use the settings in your `~/.nxc/nxc.conf`. RDP screenshots are kept in the job folder and shown on the job page.
  - ZeroLogon, PrintNightmare and SMBGhost print nothing when a host isn't vulnerable, and nothing when they're cut short. Without a clear answer, the job says *not tested*.
- **Nmap** defaults to a TCP connect scan (`-sT`), so it doesn't need root. SYN scans (`-sS`) need raw socket access: see [UDP and SYN scans](#udp-and-syn-scans).
  - The default timing is Nmap's own (`-T3`). *Polite* (`-T2`) waits 0.4 seconds between probes to a host. On a host that drops packets, the top 1000 ports take about 35 minutes with Polite and about 3 with Normal. The panel warns you when Polite will take hours. Choose it for fragile hosts, or where the rules of engagement ask for it.
  - Nmap and Nmap UDP run with `-v`, so the live output shows how far a long scan has got, when it should finish, and each open port as it's found.
- **Default scripts** (`-sC`) are on by default in Nmap and Nmap UDP. They're Nmap's "default" category: 126 scripts in Nmap 7.94, none of them intrusive, brute-force or exploit scripts. They report things such as TLS certificates, SSH host keys, HTTP titles, SMB signing and SNMP details. Be aware that `ftp-anon` logs in anonymously when it can, the SNMP scripts try the community string `public`, and the HTTP scripts send a few extra requests per web port. Turn them off in the panel if the engagement rules require.
  - Each open port's finding includes its script output.
  - These clear issues also get their own finding, *unrated* for you to rate: anonymous FTP login allowed, a Git repository exposed over HTTP, DNS recursion enabled, SMB signing not required or disabled, a TLS certificate using a publicly known key, and a TLS certificate that has expired or isn't valid yet. The job summary counts them.
  - `fingerprint-strings`, which `-sV` prints for services it can't name, isn't a script and isn't listed in findings; it stays in `nmap.txt`.
- **Hostnames with several addresses.** Nmap scans the first one. The job is marked partial and lists the others, unless you choose *All of them* under *Addresses of a hostname*. Check they all belong to the client first. IPv6 addresses aren't scanned with IPv4 ones: add them to scope.
- **No answer.** If every port on a host is filtered, Nmap can't tell a firewall that blocks you from a host that isn't there. The job says so, and the services found before are kept.
- **Nmap UDP** finds UDP services (DNS, SNMP, NTP, IKE, IPMI, SIP and others). It's offered on External infrastructure engagements, in the Discovery group.
  - UDP is slow, because hosts rate-limit the replies that show a port is closed. The choices are the top 20, top 100 or top 1000 UDP ports, or a list of common UDP services; there's no "all ports". The defaults are the top 20 and polite timing (`-T2`).
  - Light service detection (`-sV --version-light`) is on by default. It identifies services, and a silent port that answers a service probe counts as open.
  - A port that never replies is *open|filtered*: it may be open, or a firewall may drop the probe. These are listed in one finding but aren't recorded as services, so no other tool is offered them. Ports that replied are recorded as UDP services on the **Services** tab.
  - Results are saved as `nmap-udp.xml` and `nmap-udp.txt`.
- **Nikto** sometimes exits with code 1 after a completed scan, so RunBook accepts exit codes 0 and 1 for Nikto. The output is parsed either way. Its findings are marked *unrated*, because Nikto doesn't rate severity. When it can't connect, Nikto lists that among its results: RunBook says nothing was tested instead.
- **httpx** (ProjectDiscovery) runs against a host, IP or network. It probes the web services already discovered there (for example by Nmap), or common web ports if none have been found or you choose *Common web ports*.
  - Results are stored on the discovered services: status, title, server and technologies, or *No response*. They're shown on the Services tab and next to each target in the web modules' dropdowns.
  - A service that answers HTTP but that Nmap didn't recognise as web (for example an app on port 3000) becomes a web target, if it's in scope.
  - It runs with `-probe`, so targets that don't respond are recorded as such, not just left out.
  - **Screenshots** (off by default): *On* adds `-ss -system-chrome -esb -ehb -srd output`. A headless Chromium loads each live page, scripts and images included, so it sends more requests than the probe alone, and through the engagement's proxy if one is set.
    - `-system-chrome` makes httpx use the installed Chromium. Without it, httpx downloads a Chrome build from the internet when the scan starts. Until Chromium is installed (Tool check has an Install button), *On* is blocked with a note.
    - Screenshots are saved in the job's evidence folder as `output/screenshot/<host>/<hash>.png`. `-ss` also makes httpx store every response it received, under `output/response/`. `-esb -ehb` keep the screenshots and rendered pages out of `httpx.jsonl`.
    - The job page shows the screenshots, and the Services tab shows each web service's latest one. A page httpx couldn't capture says so in its finding and in the job summary.
  - `-server` and `-td` aren't the same: `-server` reports the `Server` header exactly as sent (for example `nginx/1.24.0`, or a custom value), and `-td` fingerprints technologies from the headers, cookies and page with Wappalyzer's rules (for example `Express, Nginx:1.24.0, jQuery:3.6.0`). They often overlap on the web server, but each finds things the other doesn't.
  - Kali packages it as `httpx-toolkit`, because `httpx` is the command of a Python HTTP client. RunBook uses `httpx-toolkit`.
- **wafw00f** detects a WAF in front of a web target, and which one. To provoke the WAF it sends a few requests containing attack-like test strings (an XSS snippet, a SQL `UNION SELECT`, a path traversal). They're harmless, but a client's monitoring may notice them. When a WAF is found, the other web modules show a warning for that target suggesting a lower request rate. *No WAF detected* doesn't prove there isn't one. If the site is down, the job says so instead of reporting no WAF.
- **Katana** crawls the selected target to map endpoints, parameters, forms and JavaScript files.
  - **Every crawl stays on the target:** `-fs fqdn` plus a `-cs` rule that only follows URLs with the same scheme, host, port and path prefix as the target. Links to anywhere else are not followed, even other in-scope hosts, so crawl each target separately.
  - Forms are never auto-filled or submitted.
  - Options cover JavaScript parsing (`-jc`), robots.txt and sitemap.xml (`-kf`), headless mode (`-hl`, which needs Chromium), depth, a time limit, and the request rate (10 per second by default).
  - Findings are informational lists for manual testing: every endpoint with its method and status, URLs with parameters and their parameter names, forms, JavaScript files, and potentially sensitive paths.
  - Live output is Katana's JSON lines, because `-j` makes it print the same JSON it saves.
- **Nuclei** has safe defaults for client work:
  - Out-of-band testing (interactsh) is **off** (`-ni`). Turning it on makes Nuclei send data about the target to a third-party interactsh server, so only do that if the engagement allows it.
  - Templates tagged `dos`, `intrusive` or `fuzz` are excluded unless you choose *Include*.
  - Templates that try default or common passwords (`brute`, `default-login`) are left out unless you choose *Include* under *Credential checks* and confirm. They can lock accounts.
  - Update checks are off (`-duc`), so a scan never stops to update. Update templates between engagements with `nuclei -ut`.
  - The default is 10 requests per second.

  Results are written to `nuclei.jsonl` with `-jle`, so the live output stays readable. Findings keep Nuclei's template severities (`unknown` becomes *unrated*). When there are no results, RunBook only reports a clean scan if Nuclei printed "No results found". Otherwise the job says to check the raw output.
- **Feroxbuster** runs with `--quiet` so progress bars don't flood the live output, and `--no-state` so it doesn't leave state files behind. Wordlists are read from the folders in `wordlist_dirs` in `config.toml`. If no wordlists are found, the Feroxbuster and ffuf panels still show their options, but the wordlist dropdown says *None found* and Run stays disabled until you install SecLists (Tool check has an Install button) or point `wordlist_dirs` at a folder of `.txt` wordlists.
- **ffuf** fuzzes the path beneath the selected target (`https://host/app` becomes `https://host/app/FUZZ`) and shares Feroxbuster's wordlists and sensitive-path rules.
  - Options: extensions, match codes, auto-calibration (`-ac`, on by default, to filter wildcard responses), recursion, request rate and a time limit. By default, recursion is off and the rate is 10 per second.
  - With a Burp proxy set, *All requests* (`-x`) sends every request through Burp. *Matches only* (`-replay-proxy`) sends just the paths ffuf found, which keeps Burp's history manageable.
  - ffuf writes `ffuf.json` when it finishes, but it does so even if no request got an answer. So RunBook reads ffuf's own count of errors: if every request failed, the job says nothing was tested, and if some did, it's marked partial. If there's no file at all (for example after Stop), the job says to check the raw output. If ffuf hits its own time limit before finishing the wordlist, the job is marked partial rather than clean.
  - ffuf skips TLS certificate checks by default.
- **ssh-audit** audits an SSH service's key exchange, host key, cipher and MAC algorithms.
  - Runs with `-j` (JSON). It has no output-file option, so RunBook saves its raw output as `ssh-audit.out` and reads the JSON from there.
  - Its connection rate test (which checks for DHEat exposure by opening many connections quickly) is skipped (`--skip-rate-test`) by default.
  - Exit codes 0 (no issues), 2 (warnings) and 3 (failures) all mean the audit completed. 1 is a connection error: the job fails and says why.
  - Findings are grouped by ssh-audit's note, listing the algorithms each applies to, so "using broken SHA-1 hash algorithm" is one finding. ssh-audit's *fail* notes are *unrated* for you to rate; *warn* notes are *info*. A weak-throttling (DHEat) note is *unrated*. CVEs, which only older ssh-audit versions list, are rated from their CVSS v2 score (7.0 and above high, 4.0 to 6.9 medium, below 4.0 low). The server banner and host key fingerprints are listed too.
  - ssh-audit has no `--version` option; RunBook records the version from its help text.
- **SMTP** runs Nmap's `smtp-commands`, `smtp-open-relay` and `smtp-enum-users` scripts against one mail service, as `nmap -sT -Pn -p <port> --script +smtp-commands,...`. The `+` makes the scripts run on the identified port whatever its number. They negotiate TLS themselves, so ports using TLS from the start work too.
  - *Open relay*: tries 16 combinations of MAIL FROM and RCPT TO with external addresses (at nmap.scanme.org) and stops before DATA, so no message is sent. An open relay is *unrated*.
  - *User enumeration*: tries Nmap's list of common account names with RCPT, VRFY and EXPN. It's off by default. If the server turns out to be an open relay, accepted names are marked *not reliable*, because such a server accepts any recipient.
  - *EHLO extensions*: lists them, flags *STARTTLS not advertised* (*unrated*; expected on a port that uses TLS from the start, usually 465) and lists AUTH mechanisms to check.
  - A check that didn't run, errored or gave an answer RunBook doesn't recognise is reported as *inconclusive*, never as clean. If the port is closed, the job says nothing was tested.
- **Mail DNS records** looks up a mail domain's MX, SPF (TXT), DMARC (`_dmarc` TXT) and DKIM (`<selector>._domainkey` TXT) records with one `dig` command. It's offered the hostnames in scope, so add the mail domain (such as `example.com`) as a hostname. It sends DNS queries to a resolver (this machine's, or Cloudflare, Google or Quad9), not traffic to the client's servers.
  - SPF: missing, more than one record (permerror), `+all` or `?all`, or no `all` mechanism are *unrated*; `~all` and `-all` are *info*. DMARC: missing, more than one, `p=none` or no valid policy are *unrated*; `pct` below 100, a missing `rua` and `sp` are noted.
  - DKIM selectors aren't published, so RunBook tries 22 common ones. Not finding a key doesn't show the domain has no DKIM: find the selector in a message's `DKIM-Signature` header (`s=`).
  - A query that got no response or SERVFAIL makes that check *inconclusive*, never "no record". If the resolver can't be reached, the job says nothing was checked.
  - dig has no output-file option; RunBook saves its raw output as `dig.txt`.
- **SNMP** runs snmp-check with the community string `public` or `private`. If the agent answers, that's *unrated*; everything it gave away is *info*. RunBook's reading of its output follows the tool's documented format, so check your first results against the raw `snmp-check.out`.
- **NTP and IPMI** run Nmap's scripts as a UDP scan, so they need [nmap's capabilities](#udp-and-syn-scans), like Nmap UDP.
- **ike-scan** sends one kind of request at a time. Run *Main mode*, then *Aggressive mode*.
  - It uses a random source port (`--sport=0`), because the usual one, 500, needs root. A few gateways only answer port 500: if you expect one and get no answer, run `sudo ike-scan <ip>` by hand.
  - The *Wider* transforms (the default) offer AES as well as 3DES. ike-scan's own set has no AES, so newer gateways refuse it.
  - A gateway that refuses everything offered is still reported as an endpoint. Aggressive mode being allowed is *medium*.
- **DNS (dnsrecon)** looks up one domain on one name server. The domain is one of the hostnames in scope.
  - *Records* and *DNSSEC zone walk* use dnsrecon, with its recursion and version checks off (`--disable_check_recursion --disable_check_bindversion`). *Zone transfer* uses `dig`. dnsrecon's own versions of these contact every name server the domain lists, which may be out of scope.
  - Run *Zone transfer* as well as *Records*. An allowed transfer is *high*.
- **WhatWeb** results are informational: detected technologies and disclosed versions.
- **Web checks** is RunBook's own tool (`bin/runbook-webcheck`, written in Python with only its standard library, so there's nothing to install). It checks one web target for:
  - **Cookies:** each cookie the pages set, flagging a missing `Secure` (on HTTPS), and for session cookies (names such as `session`, `PHPSESSID`, `JSESSIONID`, `token`) a missing `HttpOnly` or `SameSite`, `SameSite=None` without `Secure`, and broken `__Host-` and `__Secure-` prefix rules. CSRF cookies aren't treated as session cookies, because scripts often read them on purpose. A cookie being deleted isn't flagged.
  - **CORS:** sends each page with 5 test `Origin` headers (an arbitrary domain, `null`, a domain that starts with the site's name, one that ends with it, and the site's own `http://` origin), and reports any that `Access-Control-Allow-Origin` trusts. With `Access-Control-Allow-Credentials: true` it's *unrated*; without, *info*.
  - **HTTP methods:** what `OPTIONS` says is allowed (*info*, with a note to check `PUT`, `DELETE` and WebDAV methods by hand), and whether `TRACE` echoes the request (*unrated*).
  - **HTTP to HTTPS redirect:** requests the `http://` version of an `https://` target (`http://host`, port 80) and reports it if it serves the page instead of redirecting to `https://`. That URL is only requested when it's in scope (a hostname or IP entry covers it, a URL entry doesn't), and it's checked against scope and the engagement dates when the job is queued and again when it starts. Otherwise the panel says the check is skipped.
  - **Host header:** sends the page with `Host: runbook-host-check.invalid`, then with `X-Forwarded-Host: runbook-fwd-check.invalid`, and reports either being reflected in the `Location` header or the page (*unrated*), the basis of password-reset and cache poisoning. Off by default.
  - **security.txt:** `/.well-known/security.txt` and `/security.txt`, flagging one that's missing (*info*) or has expired (*unrated*). Only when the target is the site root.
  - **Pages:** besides the target page, it checks up to 25 (or 100) GET endpoints from the latest finished Katana crawl that covers the target: beneath the target, without query strings, static files, or logout paths (`/logout`, `/logoff`, `/signout`, `/sign-out`, `/log-out`). The panel says which Katana job it uses, or that there isn't one yet. Cookies and CORS are checked on every page; methods, the Host header and the redirect on the target only.
  - **Requests:** only GET, OPTIONS and TRACE, never following redirects, and only on the target's scheme, host and port beneath its path (plus the in-scope `http://` URL). The rate defaults to 2 a second. It goes through the engagement's proxy when one is set, including for local addresses.
  - **Errors and blocks:** a page that answers 401, 403, 429 or 5xx isn't checked, because an error page always looks clean. If that's the target itself, the job says nothing was checked. If it's only some pages, it's marked partial.
  - **Evidence:** every request and response (headers, and the start of each body) is written to `webcheck-requests.txt`, numbered, and each finding names the requests that show it. Results are in `webcheck.json`. A check that got no usable response is reported as *inconclusive*, never as clean; if the target can't be reached at all, the job fails and says so.
- **shcheck** checks HTTP security headers. It runs with `-i -x`, so information-disclosure headers (such as `Server` and `X-Powered-By`) and caching headers are reported too.
  - Findings: each missing security header, insecure values (HSTS `max-age=0`, `Referrer-Policy: unsafe-url`, `X-XSS-Protection: 0`, and CSP `'unsafe-inline'` or `'unsafe-eval'`), information-disclosure headers, and lists of the headers that are present and of caching headers. Missing and insecure headers are *unrated* so you can rate them yourself.
  - Options: GET or HEAD (GET is the default because some servers answer HEAD differently), following redirects, reporting deprecated headers (`-k`), and certificate checking.
  - shcheck has no option to write its results to a file; it prints them. RunBook saves the tool's raw output, untouched, as `shcheck.out` in the job folder, and reads the JSON from there. If the target can't be reached, the job says so instead of showing a clean result.
  - It isn't packaged for Kali. Install it with `pipx install shcheck`, or with the Install button on the Tool check page, which uses pipx and needs no sudo. RunBook adds `~/.local/bin` to its PATH so it can find `shcheck.py`.
- **testssl.sh** is only offered `https://` targets, and is given `host:port` rather than the full URL. Kali installs it as `testssl`; `testssl.sh` on PATH also works. Findings keep testssl.sh's own ratings (CRITICAL, HIGH, MEDIUM, LOW; WARN becomes *unrated*), and checks rated OK or INFO aren't listed as findings. Exit codes below 241 mean the scan completed; 241 and above are testssl.sh's own errors, such as failing to connect. `--warnings batch` stops it pausing for confirmation. *First only (--ip one)* is selected by default, so it doesn't test every address a host resolves to.
- **Nuclei (network)** runs Nuclei's network (`tcp`), protocol-aware (`javascript`) and TLS (`ssl`) templates against the non-web services Nmap identified, on infrastructure engagements only.
  - **The sweep** is one job with every service in the command: `nuclei -u host:port,host:port,… -type tcp,javascript,ssl …`. So the preview is exactly what runs, and `command.txt` records the list. Every service in it is checked against scope and the engagement dates when the job is queued, and again when it starts. If any service has left scope, or is no longer one Nmap found, the whole job is refused and the reason names that service.
  - **JavaScript templates** speak each service's real protocol (SMB, RDP, SSH, databases), and some try logins. Templates tagged `brute` or `default-login` are left out by default, because they can lock accounts. Only include them if the engagement allows it.
  - **Always excluded:** templates tagged `dos`, `intrusive` or `fuzz`. The `code` template type, which runs programs on your machine, is never used (`-code` is never passed).
  - **Out-of-band testing** (interactsh) is off by default, as for the web Nuclei module.
  - **Results** are read by the same parser as the web Nuclei module. Each finding's target is the `host:port` it matched, so it lands on the right service, section and map port.
  - **Not covered:** UDP services such as SNMP and IPMI, because Nuclei's network templates are TCP. Web services are left out too, because the web Nuclei module covers those.
  - The default is 10 requests a second.
- **CMS scanners** (WPScan, droopescan, JoomScan) are only offered the in-scope web targets where WhatWeb or httpx detected their CMS. That's the same idea as the infrastructure tools only being offered services Nmap identified. A detection on a URL also covers the paths beneath it on the same scheme, host and port. So WordPress found at `https://example.com` covers `https://example.com/blog`, but WordPress found at `/blog` doesn't cover the site root. The page WhatWeb detected it on (for example after a redirect to `/blog/`) is offered too, if it's in scope. Each dropdown says what was detected and by which tool, such as *WordPress (WhatWeb, httpx)*. Until something is detected, the panel says to run WhatWeb or httpx first. A queued job is refused if its target is no longer one where its CMS was detected.
- **WPScan** runs with `--format json --output wpscan.json`. Exit code 5 means it finished and found vulnerabilities, so RunBook accepts exit codes 0 and 5.
  - **Vulnerability data** needs a WPScan API token, which RunBook never puts on the command line. Set `WPSCAN_API_TOKEN` in the environment RunBook runs in, or put `api_token: YOUR_TOKEN` under `cli_options:` in `~/.wpscan/scan.yml`. Without a token, the job's summary says so and an info finding explains it, so a scan with no known vulnerabilities isn't mistaken for a clean result.
  - **Ratings** come from each vulnerability's CVSS score: 9.0 and above is critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, and below 4.0 low. A vulnerability without a CVSS score is *unrated*.
  - **Unrated findings**: an insecure WordPress version, enumerated users, config backups and DB exports, and notable interesting findings such as upload directory listing, debug logs and full path disclosure. Headers, readme, XML-RPC and WP-Cron are *info*.
  - **Defaults are the lighter choices**: popular plugins and themes plus users 1 to 10 (`p,t,u`), passive detection, and a 500 ms pause between requests. **For the most without an API token**, choose *Everything* under Enumerate (`p,t,tt,cb,dbe,bf,u1-50,m1-100`: popular plugins and themes, timthumbs, config backups, DB exports, backup folders, users 1 to 50 and media 1 to 100) and *Mixed* detection, which runs WPScan's passive and aggressive checks. The plugin and theme lists come from WPScan's free database. Only their known vulnerabilities need a token. The vulnerable-only choices (`vp`, `vt`) show nothing without one, because WPScan filters the list down to items it has vulnerability data for. The other choices are every known plugin and theme (very slow), WPScan's own `-e` default, vulnerable-only, and *Off*. *Off* leaves out `--enumerate`, so WPScan runs only its core checks: WordPress version, active theme and interesting findings. Plugins are not detected with *Off*.
  - **Database**: WPScan needs its database, which is free and needs no token. The *WPScan database* option updates it first by default (`--update`, which downloads from wpscan.com), so the plugin and theme lists stay current. *Don't update* (`--no-update`) is there for offline use. Run is disabled while the database is missing and *Don't update* is chosen. One of the two flags is always passed, so WPScan never stops to ask.
  - TLS certificate checks are off by default (`--disable-tls-checks`), as they are for ffuf, so self-signed certificates and Burp work.
  - **Not captured from a real run**: WPScan couldn't be installed where RunBook was developed. Its parser follows WPScan's own JSON output templates, and its test fixture was built from them. Check its first job's results against the raw `wpscan.json`.
- **droopescan** scans Drupal, SilverStripe and Moodle, using its scanner for the CMS that was detected (Drupal if more than one was).
  - **Output**: it has no output-file option, so RunBook saves its JSON output as `droopescan.json`.
  - **Proxy**: it has no proxy option either. With a proxy set on the engagement, the command starts with `env HTTP_PROXY=… HTTPS_PROXY=…`, which its HTTP library reads. The preview still matches the real command, and nothing runs through a shell.
  - **Known vulnerabilities**: droopescan reports versions, modules, themes and interesting URLs, but not vulnerabilities. The job summary reminds you to check the version against the CMS's security advisories.
  - The defaults are the 100 most common module names and one thread.
  - **Install**: it isn't packaged for Kali, and its last release imports two modules that Python 3.12 removed (`imp` and `distutils`). `setup.sh` and the Install button run `pipx install droopescan` and then `pipx inject droopescan zombie-imp setuptools`, which put them back in droopescan's own environment.
- **JoomScan** (OWASP) writes its own reports inside its install folder, which a normal user can't write to on Kali. RunBook doesn't use them: it saves the terminal output as `joomscan.out` and reads it.
  - **Reading results**: JoomScan prints a result in yellow and "nothing found" in red. RunBook reads the colours, and falls back to JoomScan's own "not found" messages if there are no colours.
  - **Known core vulnerabilities** are matched on the detected version alone, by a list JoomScan last updated in 2018. So each one is *unrated*, with a note to confirm it.
  - **Other unrated findings**: directory listing, backup, log and config files, debug mode, full path disclosure and user registration. The version, admin page, robots.txt, firewall and components are *info*.
  - **Component enumeration** (`--enumerate-components`) sends a request for each known component, so it's off by default.
- Output stays plain if a tool turns off colour when it isn't talking to a real terminal. RunBook runs tools under a pseudo-terminal to avoid that, and to stop them buffering output.

---

## Development

### Adding a tool

Each tool is one file in `modules/`. See [modules/README.md](modules/README.md) for how a module works, plus a complete example.

### Tests

```bash
.venv/bin/python -m pytest -q
```

The tests cover scope matching, every parser (including malformed and empty output, with samples captured from the real tools where possible), option validation, and full runs through the web app. The full runs use stand-in tools from `tests/fakebin`, which print sample output and copy files from `tests/fixtures`. Real tools aren't needed. Web checks is tested for real, against local test sites (a badly and a well configured one, with a self-signed certificate made with `openssl`) and a local proxy, all on 127.0.0.1.

**The real tools are checked separately**, because a stand-in never follows a redirect or fails quietly. `tests_real/` runs each tool's default command against small servers on this machine: does it stay in scope, and does RunBook read a dead or blocking target truthfully? GitHub runs it in a Kali container every week, and on changes to `modules/`. A check marked *xfail* is a fault that's known and not fixed yet.

```bash
.venv/bin/python -m pytest -q tests_real
```

`tests/test_browser.py` checks the pages in Chromium, on wide and narrow screens. It's skipped unless Playwright is installed:

```bash
.venv/bin/pip install playwright && .venv/bin/playwright install chromium
```

Before using a new or changed module on client work, try it against a practice target such as OWASP Juice Shop:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

Add `127.0.0.1` and `http://127.0.0.1:3000` to a test engagement's scope.

### Database changes

When a new version adds fields to the database, RunBook adds them to your existing database automatically when it starts. Bigger changes ship as numbered migrations, which run once, after RunBook saves a copy of your database as `runbook.db.bak-<time>`. Developer notes are at the top of the migrations section in `app/db.py`.

### Project layout

```
app/            portal: routes, job runner, scope checks, templates, static files
modules/        one file per tool
tools/          RunBook's own tools (runbook_webcheck.py)
bin/            launchers for RunBook's own tools (runbook-webcheck), added to RunBook's PATH
docs/           the screenshots in this guide
tests/          pytest suite, sample tool output, stand-in tools, local test sites
tests_real/     the same questions asked of the real tools, against local servers
config.example.toml, setup.sh, run.sh
```

`backups/` (backup zips), `results/`, `logs/`, the database and `config.toml` are created when RunBook runs and are excluded from Git.

Stack: Python 3.11+, FastAPI, Uvicorn, SQLite (SQLModel), Jinja2 templates, plain JavaScript. No external web assets are loaded, so it works offline.

### Not built yet

Evidence deletion on its own (without deleting the engagement), a Docker image, logging in with a username and password (profiles take headers, or rely on Burp), reporting, retest comparison, notifications by webhook or email, and a "run baseline" sequence.
