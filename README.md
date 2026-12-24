# RunBook

RunBook is a single-user web portal for the routine checks of a web application test or an external infrastructure test. It runs on your Kali box, and you use it from your laptop's browser through an SSH tunnel.

You set up an engagement with its dates and in-scope targets. Then you run tools one at a time, check each command before it runs, and watch the output live. RunBook keeps the raw output of every job as evidence and parses it into findings you can triage. It handles the repeatable baseline, so you have more time for manual testing.

**Tools:**

- **Discovery:** Nmap, Nmap UDP, httpx and subfinder.
- **Web:** wafw00f, WhatWeb, Katana, Feroxbuster, ffuf, Web checks (RunBook's own), shcheck, testssl.sh, Nikto and Nuclei, and the CMS scanners WPScan, droopescan and JoomScan.
- **Infrastructure:** ssh-audit, enum4linux-ng, NetExec, snmp-check, dnsrecon, ike-scan, Nuclei's network templates, testssl.sh, mail DNS lookups (SPF, DKIM, DMARC), and Nmap's scripts for SMTP, RDP, VNC, Telnet, FTP, Rsync, databases, LDAP, NTP and IPMI. [Infrastructure tools](#infrastructure-tools) lists each one.

Services that Nmap finds become targets for the tools that handle them, and a CMS that WhatWeb or httpx detects makes its scanner available for that site.

## What it does

- **Engagement types.** Each engagement is either a **Web application** test or an **External infrastructure** test (see below). The type decides which groups of tools are offered.
- **Engagements and scope.** Each engagement has dates and a list of in-scope URLs, hostnames, IP addresses or CIDR networks, each labelled production or non-production. Before every job, the server checks that the target is in scope and the engagement is within its dates. If either check fails, the job is refused with a reason.
- **One panel per tool.** Each panel has dropdowns for its options and shows the exact command that will run. The preview and the real command come from the same function, so they always match. Only values from the dropdowns are accepted, and commands never pass through a shell.
- **Missing tools are flagged.** If a module's tool isn't installed, its panel says so in red, with a link to install it from Tool check, and Run is disabled until it's installed. The options and command preview still show, so you can see what would run.
- **Gentler defaults on production.** When you pick a production target, slower timings, pauses and request rates are selected automatically. You can still change them.
- **One job at a time.** Further jobs wait in a queue. Jobs keep running if you close the browser or lose the tunnel. **Stop** ends the current job, and **Stop everything** also clears the queue.
- **Live output** with terminal colours, streamed as the tool prints it.
- **Evidence for every job**, kept unmodified in its own folder (see below).
- **Findings and triage.** Every finding links to the raw file it came from. You can mark findings as new, confirmed, false positive or needs manual check, and add notes. If a parser can't read the output, the job shows **"Parse failed: check raw output"**. RunBook never shows a clean result it couldn't confirm.
- **Burp support.** Set an upstream proxy on the engagement and httpx, Katana, wafw00f, WhatWeb, shcheck, Web checks, testssl.sh, Nikto, Nuclei, Feroxbuster, ffuf, WPScan, droopescan and JoomScan send their traffic through it. Nmap can't use a proxy, and its panel says so.
- **Authenticated testing.** Add authentication profiles (session cookies, tokens or API keys, or a session Burp keeps) and pick one in a web tool's panel. RunBook checks the session before, during and after each job, and records when it expired (see [Authentication profiles](#authentication-profiles)).
- **Duplicates merged.** The same issue reported by several tools on one host and port, such as a missing HSTS header from shcheck, Nuclei, Nikto and testssl.sh, or TRACE enabled from Web checks and Nikto, is shown as one issue that lists each source with its own evidence link (see [Merged findings](#merged-findings)).
- **Browser notifications** when a job ends, when a job finds critical or high findings, and when the queue is empty (see [Notifications](#notifications)).
- **Export** the engagement as a zip with a SHA-256 manifest, the findings as CSV, JSON or Markdown, or one issue as Markdown for your report (see [Exporting](#exporting)).
- **Backups** of RunBook's database and evidence from the **Backups** page, linked from the engagements list, which also says how long ago the last backup was. Restoring checks the backup first and saves the current state before changing anything (see [Backups](#backups)).
- **Engagements list.** Each engagement shows its dates, the job running now, how many have run or are queued, and its issues by severity with how many are left to rate. Jobs and findings update by themselves. Engagements that have ended are in their own section, closed until you open it. The **⋯** menu has Edit, the activity log, the evidence zip and Delete.
- **Engagement tabs.** Each engagement has six tabs, which stay in view on its job, activity log and edit pages too, with a tab bar showing the number of jobs, services, findings and unrated findings, a dot when something arrived since you last looked, and a green dot on Jobs while a job runs:
  - **Run**: the tools, in sections that start closed. Discovery starts open until Nmap has run.
    - **Sidebar.** Lists every section with its progress, such as *1/2*. Click one to open it and close the others. Type in *Filter tools* to find a tool by name; Enter opens the first match, and Escape clears it.
    - **Tools.** Click a section's name to open it and close the others. It shows every tool in it with its options, the exact command and *Run on all*. *Hide options* collapses a tool to one row with its state, target and Run, and RunBook remembers it, in every engagement, until you press *Show options*. *Collapse tools* in a section's heading collapses all its tools until you next open the section. A collapsed tool still shows why it can't run and how many warnings it has, and pointing at Run shows the command.
    - **Not applicable.** Tools with nothing to test are listed on one line at the end of their section; click it for the reasons. They don't count towards progress.
    - **What's done.** A ✓ marks the targets a tool has finished on in its target menu, and its state, such as *run on 1 of 4*, opens the last of those jobs.
    - Your browser remembers which sections are open for each engagement. *Open all* and *Close all* are next to the scope; *Open all* opens every section with all its tools expanded, even ones you've hidden. The *Authentication* button opens the profiles.
    - On an infrastructure engagement, the Infrastructure group is split by kind of service (see [Infrastructure sections](#infrastructure-sections)). On a web application engagement, the Web group is split by kind of test (see [Web sections](#web-sections)).
  - **Jobs**: the running job's command and full output, the queue (*Remove* takes a waiting job off it, and never stops one that has started), and the history. Click a job's number for its own page: its findings, which you can rate and triage there, its output, the command, how long it took, its options and its raw files. *Run again…*, there and in the history, opens the tool with the same target and options for you to check; nothing runs until you press Run, and an authentication profile is never chosen for you. History shows the latest 10 (with *Show all*) and can be filtered by status.
  - **The terminal** is docked at the bottom of every other tab. It opens when you press Run. *Minimise* shrinks it to one line showing the job, its running time and the queue, and it then stays that way for later jobs until you press *Show output*. When a job has finished, **✕** dismisses it until there's another one. Drag its top edge to resize it, or use the up and down arrow keys on it.
  - **Services**: what Nmap and httpx found, grouped by host, with filters (TCP or UDP, in scope only, web only, identified only, and a search). *Run a tool on it* lists the tools that haven't run on that service yet first, and says how many have (*3 of 10 run*). Those that have are under *more…*, with a tick. Each opens the Run tab with that tool and service selected; nothing runs until you press Run. Web services show their httpx screenshot.
  - **Map**: in-scope hosts and their open ports as a spider diagram: the scope in the middle, hosts around it, and each host's ports around those. Ports are coloured by kind (web service, a service a RunBook tool handles, another identified service, or a dashed `?` guess), UDP links are dashed, and a red badge counts the findings on a port (leaving out *info* and false positives). Click a port for its details, tools and links to Services and Findings; click a host to focus on it (it fans its ports out and the rest fades). Hosts with more than 8 ports start collapsed on maps of four or more hosts: click one to open it. Filters: TCP, UDP, hide `?` guesses, only hosts with issues; *grouped by subnet* clusters hosts by /24 (or by domain for hostnames). Drag to pan, scroll to zoom, and download the map as SVG or PNG for a report. It's drawn in the browser with no external libraries, so it works offline.
  - **Screenshots**: the latest httpx screenshot of each web service, with filters by address, title and status.
  - **Findings**: grouped by target, with the target that has the worst issue first, and the worst issues first within it. Set each issue's severity and triage state, and add notes. *Filter* by severity (*info* is hidden until you ask for it), triage state, tool and target, or search. *Merge duplicates* (on by default) shows the same issue from several tools or runs as one row. The filters and exports stay in view as you scroll, and so does the bar for setting the severity or triage state of everything you've ticked. Changes are saved straight away and recorded in the activity log. Rows stay where they are while you work, and are sorted again when you change a filter or reload the page. Filters are kept in the page address, so a filtered view survives a reload and can be bookmarked. The number on the tab counts merged issues, and *unrated* counts the ones left to rate, leaving out false positives.
- **Activity logs.** Each engagement has its own log of scope changes, jobs and triage changes, as an evidence trail. Search it, or pick one kind of action. The page shows the latest 1,000 entries and says so when there are more, with *Show all*. App-wide events (tool installs, deleted engagements, Stop everything) go to a separate **App activity** page, linked from the engagements list and the Tool check page, so one client's log never mentions another engagement.
- **Deleting an engagement.** Use **Delete…** in the engagement's **⋯** menu on the engagements list, or select **Edit engagement** and open *Delete engagement* at the bottom of the page. Either way, type the engagement's name to confirm. This removes its scope, jobs, findings, notes, discovered services and activity log from RunBook. Raw evidence on disk is **kept** unless you tick the box to delete it. Even then, only the job folders RunBook created are removed, never other files in the results folder. Deleting is refused while one of the engagement's jobs is queued or running. An "engagement deleted" entry is kept on the App activity page.
- **Light and dark mode.** By default RunBook follows your system setting. The button in the top bar cycles between System, Light and Dark, and your browser remembers the choice.

## Install on Kali

```bash
git clone <your-repo-url> RunBook
cd RunBook
bash setup.sh
```

Run it as your normal user, not root. It uses `sudo` where needed and asks for your password once. On a fresh Kali build, `setup.sh`:

1. installs Python's venv support (`python3-venv`), which a fresh Kali doesn't include
2. creates the `.venv` virtual environment and installs RunBook's Python packages. A broken `.venv` left by an earlier failed attempt is detected and rebuilt.
3. creates `config.toml` from `config.example.toml`, if there isn't one
4. checks for every testing tool and, after one confirmation, installs the missing ones with apt: `nmap httpx-toolkit katana whatweb wafw00f testssl.sh nikto nuclei feroxbuster ffuf ssh-audit bind9-dnsutils chromium seclists pipx wpscan joomscan subfinder snmp-check enum4linux-ng netexec ike-scan dnsrecon`. It then installs shcheck and droopescan with pipx and downloads Nuclei's templates.
5. offers to give nmap raw socket capabilities, so Nmap UDP and SYN scans run without sudo (see [UDP and SYN scans](#udp-and-syn-scans))
6. offers to add the optional sudo rule that lets the Tool check page install tools later (see below). If you added the rule with an older RunBook, it offers to update it so it covers the newer tools.
7. runs the test suite, which uses stand-in tools and doesn't touch the network or any target

It's safe to run again at any time: it only installs what's missing. If something can't be installed, for example a package your apt sources don't have, it carries on and lists it as a warning at the end.

Options:

| Option | Effect |
|---|---|
| `--yes` | Install missing tools without asking |
| `--no-tools` | Set up RunBook only, not the testing tools |
| `--skip-tests` | Don't run the test suite at the end |
| `--sudo-rule` | Add the Tool check install rule without asking |
| `--nmap-caps` | Give nmap raw socket capabilities without asking |

RunBook needs Python 3.11 or newer, and it's tested on Python 3.14, the current Kali version.

## Start it

```bash
./run.sh
```

(`setup.sh` makes `run.sh` executable. If it isn't, use `bash run.sh`.)

RunBook listens on `127.0.0.1:8000` only. From your laptop, open an SSH tunnel to the Kali box:

```bash
ssh -L 8000:127.0.0.1:8000 you@kali-box
```

Then browse to http://localhost:8000.

RunBook has no login, because it's designed for one user reaching it only through the tunnel. Don't change `bind` to a network address: anyone who could reach the port could run tools from your box.

## Check your tools first

Open **Tool check** in the top bar before using RunBook on client work, and again after updating Kali. The line at the top says whether everything is ready. Below it is one row for each program, with those that need attention first, and the tools that use it (Nmap runs many of them). For each program it shows:

- **Installed:** the installed version, and where it is on PATH.
- **Options RunBook uses:** RunBook runs the program's help command and looks for every option it passes. *Not found* usually means the option was renamed or removed in your version, so that tool's command may fail until its module is updated. It says which tool is affected.
- **Install:** for a tool that's missing, an Install button (see below), or the command to run in a terminal.

There's also an **Environment** section: whether the results folder is writable, how many wordlists each wordlist folder has, whether RunBook is running as root, whether Chromium is installed (for httpx screenshots and Katana's headless mode), and whether Nmap SYN and UDP scans are available. If they aren't, it has a **Set capabilities** button.

### Installing missing tools

RunBook runs as your normal user, so it can't install packages by itself. When you run `setup.sh` in a terminal, it asks whether RunBook may install missing tools. If you answer yes, it adds `/etc/sudoers.d/runbook-installs`, a sudo rule that lets your user run only these commands without a password:

- `apt-get update`
- `apt-get install -y` followed by one of: `nmap httpx-toolkit katana wafw00f whatweb testssl.sh nikto nuclei feroxbuster ffuf ssh-audit bind9-dnsutils chromium seclists pipx wpscan joomscan subfinder snmp-check enum4linux-ng netexec ike-scan dnsrecon`
- `setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap`, exactly, for the Set capabilities button

A rule added by an older RunBook doesn't include the newer packages or the `setcap` command; run `bash setup.sh --sudo-rule` to update it.

With the rule in place, each missing tool on the Tool check page has an **Install** button, and so does SecLists if its wordlists are missing. The install runs in the background, one at a time, with its output shown on the page. It's saved to `logs/installs/` (RunBook's own logs, kept apart from client evidence) and recorded on the App activity page. The page only ever installs those packages. shcheck and droopescan are the exception: they aren't Kali packages, so their Install buttons use pipx as your user, which needs no sudo (`pipx install shcheck`, and `pipx install droopescan` followed by `pipx inject droopescan zombie-imp setuptools`; see [the droopescan notes](#notes-on-the-tools)). If pipx itself is missing, the page offers to install it first.

Without the rule, the page shows the `sudo apt install` command to copy into a terminal instead. To remove the rule later:

```bash
sudo rm /etc/sudoers.d/runbook-installs
```

## Using it

1. Select **New engagement**. Enter the dates, then the targets from the statement of work, one per line, in the production or non-production box. Or use **Upload .txt** under either box to add targets from a plain `.txt` file with one target per line. Only `.txt` files are accepted (up to 1 MB). Blank lines, `#` comments and targets already listed are skipped. Uploaded targets are added to the box for you to check, and every target is validated when you save.
2. On the engagement page, use **Check** in the scope bar to confirm a target is treated as you expect.
3. Run **Nmap** against a hostname or IP. The web services it finds appear on the **Services** tab, and in-scope ones are added to the target dropdowns of the web modules. Then run **httpx** on the same host to confirm which of them actually answer HTTP. Each web target in the dropdowns then shows httpx's result, such as *HTTP 200 · Customer Portal* or *no HTTP response*.
4. Run **wafw00f** against a web target before the heavier tools. If it finds a WAF, the other web modules show a warning for that target.
5. Run **Katana**, **WhatWeb**, **shcheck**, **Web checks**, **testssl.sh**, **Nikto**, **Nuclei**, **Feroxbuster** and **ffuf** against the web targets. Check each command preview first. Run Web checks after Katana, so it checks the endpoints Katana found as well as the target page.
6. If WhatWeb or httpx detected WordPress, Drupal, SilverStripe, Moodle or Joomla on a target, run **WPScan**, **droopescan** or **JoomScan** on it. Their dropdowns list only the targets where the CMS was detected, and say which tool detected it.
7. To test as a logged-in user, add an authentication profile with the **Authentication** button next to the scope, then pick it in the panels you want to run authenticated (see [Authentication profiles](#authentication-profiles)).
8. Triage the findings on the **Findings** tab, and use the evidence links to check them against the raw output. Rate the ones the tools left *unrated*, then export them for your report from the *Export* menu.

On an **External infrastructure** engagement, run Nmap with service detection on (and *All ports* if services may be on unusual ports). The Infrastructure tools are then offered the services Nmap identified, and the Web tools the web services it found, plus any URLs in scope. Use **Run on all** to cover every discovered service of a kind.

### Engagement types

Choose the type when you create the engagement. Tools are grouped on the Run tab:

| Type | Groups shown | Web tools are offered |
|---|---|---|
| Web application | Discovery, Web | URLs in scope, `http://` and `https://` on each in-scope hostname and IP, and in-scope web services Nmap or httpx find |
| External infrastructure | Discovery, Infrastructure, Web | URLs in scope, and in-scope web services Nmap or httpx find. Nothing is guessed: no `http://` or `https://` on in-scope hostnames and IPs |

- **Discovery:** Nmap, httpx, subfinder, and on infrastructure engagements Nmap UDP. **Web:** Katana, wafw00f, WhatWeb, shcheck, Web checks, testssl.sh, Nikto, Nuclei, Feroxbuster, ffuf, WPScan, droopescan, JoomScan. **Infrastructure:** see [Infrastructure tools](#infrastructure-tools).
- On an External infrastructure engagement with no URLs in scope, the Web group shows *Run Nmap first. Web tools appear here once web services are found.* until Nmap finds an in-scope web service. The panels appear by themselves when the Nmap job finishes. A URL you add to scope (for example a virtual host such as `https://portal.example.com`, which a scan of its IP won't find) is offered to the web tools straight away.
- The server refuses a tool that isn't in the engagement's type, when the job is queued and again when it's due to start.
- You can change the type later under **Edit engagement**. Jobs, findings and discovered services are kept; only the tools offered change. A queued job that no longer fits the new type (or whose target is no longer offered) is refused when it's due to start. The change is recorded in the activity log.
- Engagements created before types existed are Web application engagements.

### Infrastructure tools

Each tool is offered the services Nmap identified for it, except Mail DNS records, which takes the mail domains in scope.

| Section | Tool | What it does |
|---|---|---|
| All services | Nuclei (network) | Nuclei's network, JavaScript and TLS templates against every non-web service, or one |
| Remote access | ssh-audit | Key exchange, host keys, ciphers and MACs |
| | RDP | Nmap scripts: encryption, NLA, NTLM info and known vulnerabilities |
| | NetExec RDP | Login screen screenshot where NLA is off |
| | VNC | Nmap scripts: server info, desktop title and authentication bypass |
| | Telnet | Nmap scripts: NTLM info and encryption support |
| Mail | SMTP | Nmap scripts: EHLO extensions, STARTTLS, open relay and user enumeration |
| | Mail DNS records | MX, SPF, DMARC and DKIM, looked up with dig |
| TLS services | testssl.sh | Protocols, ciphers, certificate and known TLS vulnerabilities on non-web services |
| Databases | MSSQL | Nmap scripts: server and NTLM info, empty passwords and the admin connection (DAC) |
| | MySQL | Nmap scripts: server info, empty passwords, users and CVE-2012-2122 |
| | PostgreSQL | Nmap: version, TLS certificate and ciphers |
| | MongoDB | Nmap scripts: server info and databases listed without a login |
| | Redis | Nmap scripts: server info and access without a login |
| Management | SNMP | snmp-check: system info, users, processes, interfaces, routing and software |
| | IPMI | Nmap scripts: version and the cipher zero authentication bypass |
| | NetExec WinRM | Service detection and null-session check |
| Name and time | DNS (dnsrecon) | Records, zone transfers and reverse lookups |
| | NTP | Nmap scripts: server info and monlist amplification |
| VPN | ike-scan | IKE endpoints, fingerprinting and aggressive mode |
| File sharing | SMB (enum4linux-ng) | Shares, users, groups, password policy and OS info |
| | NetExec SMB | Null-session enumeration and checks for known vulnerabilities |
| | FTP | Nmap scripts: anonymous login, banner, bounce and known vulnerabilities |
| | NetExec FTP | Anonymous login |
| | NetExec NFS | Shares and root escape |
| | Rsync | Nmap scripts: shared folders |
| Directory | LDAP | Nmap scripts: Root DSE and anonymous search |

SNMP, IPMI, NTP, IKE and often DNS run over UDP, so run **Nmap UDP** to find them.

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

On a Web application engagement, the Web group shows one section per kind of test: **Fingerprinting** (wafw00f, WhatWeb), **Crawling and content discovery** (Katana, Feroxbuster, ffuf), **Headers, cookies and TLS** (Web checks, shcheck, testssl.sh), **Vulnerability scanning** (Nikto, Nuclei) and **CMS** (WPScan, droopescan, JoomScan). The tool panels are the same as everywhere else. Discovery stays above the sections.

- **Targets.** Each open section shows its in-scope web targets as pills (`https://` is left off; `http://` is kept so the two stay apart), up to six and then *+N more*.
- **What's been tested.** Each tool says how many of its targets it has run on: *✓ run on 2 of 2* when done, *run on 1 of 2* (amber) when partly done. A section counts a tool as run once it has run on every target (*1 of 2 tools run*, *Not run yet*, *✓ 2 of 2 tools run*). The line above gives the total in tool runs, counting each tool once per target, such as *7 of 19 tool runs done*. These update as jobs finish, without reloading the page or resetting the options you've chosen.
- **CMS.** The section says what was detected and by which tool, such as *Detected: WordPress (WhatWeb, httpx)*, and shows the scanners for it on the sites where it was found. Scanners whose CMS hasn't been detected are listed in a dashed *Not detected* box instead of as panels. Until anything is detected, the section says to run WhatWeb or httpx first.

A module chooses its section with `web_family`; CMS scanners go in CMS automatically (see `modules/README.md`). Infrastructure engagements are unchanged.

### Service targets and "Run on all"

Infrastructure tools work on the services Nmap has already found, so the scope is never rescanned:

- Each tool declares the Nmap service names it handles: ssh-audit takes `ssh`, SMTP takes `smtp`, `smtps` and `submission`. Its target list holds `host:port` for every in-scope service where Nmap **identified** one of those names with service detection (`-sV`). A name Nmap only guessed from the port number (shown with a `?` on the **Services** tab) isn't used, so SSH on port 2222 is offered and an unidentified port 22 isn't. Run Nmap with service detection on, and with the ports you need (*All ports* finds services on unusual ports).
- Until Nmap has found a matching service, the panel says to run Nmap first.
- A `host:port` target is in scope when its host is: a hostname, IP or network entry. A URL entry doesn't cover other services on the same host.
- On infrastructure engagements, testssl.sh gets a second panel under Infrastructure for non-web TLS services: ones Nmap saw TLS on (such as `imaps`, `smtps`), and plain-text protocols that can upgrade with STARTTLS (SMTP, submission, IMAP, POP3, FTP, LDAP, XMPP, NNTP, PostgreSQL, MySQL), run with `--starttls <protocol>`. Its Web panel keeps the `https://` services. Non-web traffic isn't sent through the engagement's proxy.
- When a panel has two or more discovered services, **Run on all N discovered … services** queues one job per service, still run one at a time, with the options shown. On production targets, options with a gentler production default always use it. Every target is checked first, and nothing is queued unless all pass. If the list of services changed since the page loaded, nothing is queued and you're asked to reload. This is offered on service tools, and on the web tools on infrastructure engagements. On web tools it covers the URLs in scope as well as the discovered web services. The activity log records it as "run on all".

### How scope matching works

| Scope entry | Allows |
|---|---|
| `https://app.example.com/shop` | That URL and paths beneath it, on the same scheme and port. **Not** port scanning the host. |
| `app.example.com` | Port scanning the host, and any URL on it, on any port |
| `203.0.113.10` | Port scanning that IP, and any URL on it |
| `203.0.113.0/28` | IPs and smaller networks inside it, and URLs on those IPs |

Job targets can also be a single service, `host:port` (for example `mail.example.com:25` or `[2001:db8::1]:22`), which is allowed by the same entries as its host. Scope entries themselves can't include a port: use a URL for a web service.

No DNS lookups are made, so a hostname never matches an IP entry. If port scanning is allowed, add the hostname as well as the URL.

## Authentication profiles

Web tools run unauthenticated unless you choose otherwise. To test as a logged-in user, add a profile with the **Authentication** button on the Run tab, then pick it in a tool's **Authentication** dropdown.

- **Always off by default.** Every panel's Authentication dropdown starts at *None (unauthenticated)*, including after a reload or a change of target. Your choice isn't remembered between runs, *Run on all* is always unauthenticated, and there's no setting for a default profile.
- **Applies to one in-scope URL.** A profile is offered to web tools on that URL and the paths beneath it, never to other hosts.
- **How the session is kept:**
  - *RunBook sends these headers.* For sessions that last the whole scan: a session cookie, an API key or a long-lived bearer token. Paste the headers, one per line, or use *Paste a Burp request…* to copy the `Cookie`, `Authorization` and token headers out of a raw request.
  - *Burp keeps the session.* For tokens that refresh or rotate. RunBook adds no headers; a session handling rule in Burp (Settings → Sessions) logs back in and adds the session to traffic going through the engagement's proxy. This needs the engagement's proxy, and the rule's scope must cover the tools' traffic.
- **Logged-in check.** A page beneath the profile's URL and how to tell it's logged in: status 200 and containing some text (such as *Sign out*), status 200, or not redirecting to a login page. *Check session* (in the form, or on a saved profile) requests it with the headers and without, to show the headers are what logs it in. Saving a profile checks it straight away.
- **Checks during jobs.** RunBook checks the session before the job starts, every 2, 5 or 10 minutes while it runs (or only before and after), and after it ends. The checks also keep idle-timeout sessions alive. Each check is shown in the live output and saved as `session-checks.jsonl`, and the job page lists them.
  - If the session isn't logged in when the job is due to start, the job is refused and the tool never runs.
  - If it expires during the job, the job says when (*Admin user's session expired between 18:13 and 18:18*), and either keeps running or is stopped, as the profile says. Findings that a tool reported after the last good check are marked *after session expired* (only for tools whose output gives a time for each result: Nuclei). The profile is marked *Session expired*, and jobs using it are refused until you update its values or check it again.
- **Never request these paths.** Paths such as `/logout` that would end the session or change data. Katana (`-cos`), Feroxbuster (`--dont-scan`) and Web checks honour them. ffuf, Nikto, Nuclei, WhatWeb, shcheck and WPScan can't skip paths, so their panels warn you when a profile lists some.
- **Which tools take a profile:** Katana, Feroxbuster, ffuf, Nuclei, Nikto (`-Add-header`), WhatWeb (`--header`), shcheck (`-a`), WPScan (`--headers`) and Web checks. httpx, wafw00f, testssl.sh, droopescan, JoomScan and the infrastructure tools don't.
- **Values are secret:**
  - They're never shown again after saving; the profile list shows only cookie names and the last 4 characters of other values. Leave the box blank when editing to keep them.
  - Commands, the command preview, `command.txt`, the activity log and exports show placeholders such as `«Admin user: Cookie»`. RunBook only puts the real values in the command when it starts the tool.
  - The live output, `stdout.log`, `findings.json` and findings have the values replaced, including URL-encoded values and each cookie value or bearer token on its own.
  - Tools' own output files are evidence and are kept as the tools wrote them, so they can contain session values. The export's `README.txt` lists the authenticated jobs and says so, and `jobs.csv` has an *authentication* column.
  - Values are stored in RunBook's database on the Kali box, and while a job runs they're in the tool's command line, which other users of the machine could see with `ps`.
  - *Clear the header values when the engagement ends* (on by default) empties them the first time RunBook looks at the engagement after its end date. Deleting a profile or the engagement deletes the values too.
- **Recorded:** each job's profile is shown on the job page, in the jobs list and in `versions.txt`. Adding, editing, checking and deleting profiles are recorded in the activity log, without values.

## Merged findings

Several tools often report the same issue. With **Merge duplicates** on (the default), the Findings tab shows them as one issue. A merged issue shows how many sources it has and which tools they came from. Open it to see each source's tool, job, severity, triage state and output. The Evidence column links to each raw file.

Findings are merged when they're about the same host and port, and either:

- a rule recognises them as the same issue. The rules cover missing security headers (shcheck, Nuclei's `http-missing-security-headers`, Nikto, testssl.sh's HSTS check), headers that disclose software (shcheck, Nikto), TLS 1.0/1.1 and SSLv2/v3, expired and self-signed certificates (testssl.sh, Nuclei, Nmap), an exposed `.git` (Nmap, Nuclei, and `/.git` paths found by Feroxbuster, ffuf or Katana), the same sensitive path found by Feroxbuster, ffuf and Katana, directory listing (Nikto, Nuclei, JoomScan, WPScan), anonymous FTP (Nmap, Nuclei), a cookie without its security flags (Web checks, Nikto, by cookie name), TRACE enabled (Web checks, Nikto) and a reflected Host header (Web checks, Nuclei's `host-header-injection`). The rules are in `app/merge.py`.
- or they're an exact repeat: the same tool, title and detail, as when you run a tool again. Different findings that only share a title stay separate.

Merging never changes or deletes findings. Each source keeps its own severity, triage state, notes and evidence link, and turning *Merge duplicates* off shows them all again. A merged issue takes the highest severity its sources gave it, leaving out any marked false positive, unless you've rated it (see below). Setting its triage state or notes sets them on every source, and the activity log records each change. If its sources have different triage states, it shows *Mixed* until you set one. A triage filter shows a merged issue if any of its sources has that state.

## Severity ratings

Each tool's rating is the starting point. Many findings start as *unrated*, because the tool doesn't rate them or the rating depends on the application. Choose a severity on the **Findings** tab to set your own:

- Your rating is used everywhere: counts, sorting, filters, the map and exports. The finding shows what the tool said, with *Undo* to go back to it.
- The tool's rating is never changed. The CSV and JSON exports have it as `tool_severity`, next to yours in `severity`, and raw evidence stays as the tool wrote it.
- Rating a merged issue rates every source. If a later run of a tool reports the same issue again, your rating still applies to it.
- Each change is recorded in the activity log with the old and new severity.

## The browser tab's title

While a job runs, every page's title starts with it, such as *● Nikto running*, so you can see it from another tab. If it ends while you're on another tab, the title says so (*✓ Nikto finished*) until you come back. Browsers slow pages down in the background, so this can lag by up to a minute.

## Notifications

Use the bell in the top bar to turn on browser notifications. Your browser asks for permission once. You can choose to be told about:

- each job that finishes, fails or is stopped (including a queued job that was refused when it was due to start), with its summary
- jobs that find critical or high findings: these stay on screen until you dismiss them, and clicking one opens those findings
- the queue being empty, after the last job ends

Notifications appear while a RunBook tab is open in the browser, including in the background. If several RunBook tabs are open, only one of them shows each notification. The settings are kept in your browser. Browsers only allow notifications on `https://` or `http://localhost`, so open RunBook through the SSH tunnel at `http://localhost:8000`. If you've blocked notifications for the site, allow them in the browser's site settings and reload the page.

## Exporting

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
- **Issues CSV**, **Findings CSV** and **Findings JSON**: the same files as in the zip. In the CSVs, a cell that starts with `=`, `+`, `-` or `@` gets a leading `'`, so a spreadsheet doesn't run tool output as a formula.
- **Markdown**: every issue except false positives and *info* (add `?info=1` to the address to include *info*). Each issue has its severity, triage state, affected targets, sources, references (CVE, CWE, CVSS) and notes, then each source's output in a code block. Issues are numbered `RB-001`, `RB-002` and so on, most severe first.
- **Copy as Markdown**: in an issue's details, this copies just that issue in the same format, ready to paste into a report.

## Evidence folders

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

## Backups

Everything RunBook knows is in two places: its database (`runbook.db`) and the evidence folders. Open **Backups** on the engagements list to save both in one zip. The engagements list says how long ago the last backup was and how many jobs have run since, and turns red after 14 days. It says nothing when no job has run since the last backup.

- **What to back up.** *Database and evidence* (the default) saves the database and every job's evidence folder, wherever it is, including engagements with their own results folder. *Database only* is much smaller and saves everything except the raw evidence. The page shows roughly how big each will be.
- **Authentication values are left out** unless you tick the box. Session cookies, tokens and API keys are blanked in the backup's copy of the database, and those profiles come back as *Cleared* after a restore, so you enter them again. Tick it only if you want the zip to hold live client credentials.
- **While a job runs.** You can back up at any time. The database is copied with SQLite's backup API, so it's always consistent, but a running job's evidence folder may be incomplete. The page warns you, and the manifest records which jobs were queued or running.
- **What's in the zip:** `runbook.db`, `evidence/<job id>/...`, `manifest.json` (when, what kind, counts, each job's original evidence folder, and the SHA-256 of every file) and `SHA256SUMS` (check it with `sha256sum -c SHA256SUMS` after unzipping). Links in evidence folders are never followed.
- **Checking.** Every backup is checked as soon as it's made, and **Verify** checks it again: every file against its SHA-256, and the database with SQLite's integrity check.
- **Where they're kept.** In `backups/` next to RunBook, or the folder set by `backup_dir` in `config.toml`. The folder is readable only by you and excluded from Git. The newest 10 backups are kept (`backup_keep`), plus 3 *Before restore* backups; older ones are deleted when a new one is made. There are no automatic backups.
- **Keep a copy off the box.** A backup on the Kali box is lost with the box. **Download** copies one to your laptop through the SSH tunnel, or point `backup_dir` at an external or encrypted drive.
- **Uploading.** *Upload a backup* brings back one you downloaded, for example to restore it on a new Kali box. The file streams to disk with a progress bar and is checked completely before it's kept. If any check fails, it's deleted. It's refused if it would leave less than 512 MB free. Uploading never restores: use **Restore…** afterwards. Uploaded backups are marked *Uploaded* and kept until you delete them, and they don't count as your last backup on the engagements list. For very large backups, `scp` into the backups folder is faster; they're listed as soon as they're there.
- **Only from RunBook's own pages.** RunBook has no login, so creating, uploading, verifying, restoring and deleting backups are refused (403) when the browser says the request came from another site. This stops a web page open in the same browser from using the tunnel to upload and restore a backup. Requests from `curl` or scripts on the box, which send no `Origin` or `Sec-Fetch-Site` header, are allowed.
- Creating, uploading, restoring and deleting backups is recorded on the App activity page.

### Restoring

**Restore…** first shows what was checked, how many engagements, jobs and findings there are now and in the backup, and where each engagement's evidence will go. Type `restore` to confirm.

- **Checked first.** If any file doesn't match its SHA-256, or the database fails its integrity check, nothing changes.
- **Not while jobs run.** A restore is refused while a job is queued or running. Stop it, or use Stop everything. The queue is paused during the restore, and new jobs are refused until it ends.
- **Undo.** Before anything changes, the current database is saved as a *Before restore* backup (database only, without authentication values). Restoring that undoes the restore.
- **The database is replaced** with the backup's. Jobs that were queued or running when the backup was made are marked stopped or failed, because they can't carry on.
- **Evidence goes back where it was.** Each job's evidence goes back to its original folder if that folder is in RunBook's results folder, or still exists and is writable. Otherwise, for example a USB drive that isn't mounted or a different machine, it goes under `results/restored-<time>/` and the engagement and its jobs are pointed at the new folder. The dialog shows which. A folder outside the results folder is never created, so nothing is written onto an empty mount point.
- **Evidence is never overwritten.** Files already there and identical are skipped, and missing ones are added. If a file exists with different content, the restore stops before changing anything and lists it. It also stops if a disk doesn't have room for the evidence.
- **Job folders are checked.** RunBook serves evidence from each job's folder, so after a restore any job whose folder isn't a RunBook job folder (`<time>_job<id>`, a full path) has it cleared. An edited backup can't point RunBook at other files on the box.
- A backup from an older RunBook is updated to the current database format after it's restored, as on startup.

## UDP and SYN scans

UDP (`-sU`) and SYN (`-sS`) scans need raw sockets, which normally means root. RunBook doesn't run scans with sudo. Instead, the nmap program itself is given just the network capabilities it needs, once:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap
```

`setup.sh` offers to do this, and Tool check has a **Set capabilities** button. RunBook then adds `--privileged` to UDP and SYN scans, which tells Nmap to use the capabilities: without it, Nmap refuses these scans for a normal user even when it has them.

- This gives nmap raw network access, not root: it can't read other users' files or change the system. Any user on the machine can then send raw packets with nmap, which is fine on a single-user Kali box.
- **Updating nmap removes the capabilities**, because the update replaces the file. Tool check then shows *not available*; use **Set capabilities** again.
- Until the capabilities are set, the Nmap UDP panel and a SYN scan in the Nmap panel say why and Run is disabled. TCP connect scans always work.
- The Set capabilities button needs the sudo rule (see [Installing missing tools](#installing-missing-tools)), which allows only that exact `setcap` command. Without the rule, the page shows the command to run in a terminal.

## Notes on the tools

- **Nmap** defaults to a TCP connect scan (`-sT`), so it doesn't need root. SYN scans (`-sS`) need raw socket access: see [UDP and SYN scans](#udp-and-syn-scans).
- **Default scripts** (`-sC`) are on by default in Nmap and Nmap UDP, on production and non-production targets. They're Nmap's "default" category: 126 scripts in Nmap 7.94, none of them intrusive, brute-force or exploit scripts. They report things such as TLS certificates, SSH host keys, HTTP titles, SMB signing and SNMP details. Be aware that `ftp-anon` logs in anonymously when it can, the SNMP scripts try the community string `public`, and the HTTP scripts send a few extra requests per web port. Turn them off in the panel if the engagement rules require.
  - Each open port's finding includes its script output.
  - These clear issues also get their own finding, *unrated* for you to rate: anonymous FTP login allowed, a Git repository exposed over HTTP, DNS recursion enabled, SMB signing not required or disabled, a TLS certificate using a publicly known key, and a TLS certificate that has expired or isn't valid yet. The job summary counts them.
  - `fingerprint-strings`, which `-sV` prints for services it can't name, isn't a script and isn't listed in findings; it stays in `nmap.txt`.
- **Nmap UDP** finds UDP services (DNS, SNMP, NTP, IKE, IPMI, SIP and others). It's offered on External infrastructure engagements, in the Discovery group.
  - UDP is slow, because hosts rate-limit the replies that show a port is closed. The choices are the top 20, top 100 or top 1000 UDP ports, or a list of common UDP services; there's no "all ports". Production targets default to the top 20 and polite timing (`-T2`).
  - Light service detection (`-sV --version-light`) is on by default. It identifies services, and a silent port that answers a service probe counts as open.
  - A port that never replies is *open|filtered*: it may be open, or a firewall may drop the probe. These are listed in one finding but aren't recorded as services, so no other tool is offered them. Ports that replied are recorded as UDP services on the **Services** tab.
  - Results are saved as `nmap-udp.xml` and `nmap-udp.txt`.
- **Nikto** sometimes exits with code 1 after a completed scan, so RunBook accepts exit codes 0 and 1 for Nikto. The output is parsed either way. Its findings are marked *unrated*, because Nikto doesn't rate severity.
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
  - Options cover JavaScript parsing (`-jc`), robots.txt and sitemap.xml (`-kf`), headless mode (`-hl`, which needs Chromium), depth, a time limit, and the request rate (10 per second on production targets).
  - Findings are informational lists for manual testing: every endpoint with its method and status, URLs with parameters and their parameter names, forms, JavaScript files, and potentially sensitive paths.
  - Live output is Katana's JSON lines, because `-j` makes it print the same JSON it saves.
- **Nuclei** has safe defaults for client work:
  - Out-of-band testing (interactsh) is **off** (`-ni`). Turning it on makes Nuclei send data about the target to a third-party interactsh server, so only do that if the engagement allows it.
  - Templates tagged `dos`, `intrusive` or `fuzz` are excluded unless you choose *Include*.
  - Update checks are off (`-duc`), so a scan never stops to update. Update templates between engagements with `nuclei -ut`.
  - Production targets default to 10 requests per second.

  Results are written to `nuclei.jsonl` with `-jle`, so the live output stays readable. Findings keep Nuclei's template severities (`unknown` becomes *unrated*). When there are no results, RunBook only reports a clean scan if Nuclei printed "No results found". Otherwise the job says to check the raw output.
- **Feroxbuster** runs with `--quiet` so progress bars don't flood the live output, and `--no-state` so it doesn't leave state files behind. Wordlists are read from the folders in `wordlist_dirs` in `config.toml`. If no wordlists are found, the Feroxbuster and ffuf panels still show their options, but the wordlist dropdown says *None found* and Run stays disabled until you install SecLists (Tool check has an Install button) or point `wordlist_dirs` at a folder of `.txt` wordlists.
- **ffuf** fuzzes the path beneath the selected target (`https://host/app` becomes `https://host/app/FUZZ`) and shares Feroxbuster's wordlists and sensitive-path rules.
  - Options: extensions, match codes, auto-calibration (`-ac`, on by default, to filter wildcard responses), recursion, request rate and a time limit. On production targets, recursion is off and the rate is 10 per second.
  - With a Burp proxy set, *All requests* (`-x`) sends every request through Burp. *Matches only* (`-replay-proxy`) sends just the paths ffuf found, which keeps Burp's history manageable.
  - ffuf writes `ffuf.json` when it finishes, so an empty result list means it completed and matched nothing. If there's no file at all (for example after Stop), the job says to check the raw output.
  - ffuf skips TLS certificate checks by default.
- **ssh-audit** audits an SSH service's key exchange, host key, cipher and MAC algorithms.
  - Runs with `-j` (JSON). It has no output-file option, so RunBook saves its raw output as `ssh-audit.out` and reads the JSON from there.
  - Its connection rate test (which checks for DHEat exposure by opening many connections quickly) runs by default and is skipped (`--skip-rate-test`) by default on production targets.
  - Exit codes 0 (no issues), 2 (warnings) and 3 (failures) all mean the audit completed. 1 is a connection error: the job fails and says why.
  - Findings are grouped by ssh-audit's note, listing the algorithms each applies to, so "using broken SHA-1 hash algorithm" is one finding. ssh-audit's *fail* notes are *unrated* for you to rate; *warn* notes are *info*. A weak-throttling (DHEat) note is *unrated*. CVEs, which only older ssh-audit versions list, are rated from their CVSS v2 score (7.0 and above high, 4.0 to 6.9 medium, below 4.0 low). The server banner and host key fingerprints are listed too.
  - ssh-audit has no `--version` option; RunBook records the version from its help text.
- **SMTP** runs Nmap's `smtp-commands`, `smtp-open-relay` and `smtp-enum-users` scripts against one mail service, as `nmap -sT -Pn -p <port> --script +smtp-commands,...`. The `+` makes the scripts run on the identified port whatever its number. They negotiate TLS themselves, so ports using TLS from the start work too.
  - *Open relay*: tries 16 combinations of MAIL FROM and RCPT TO with external addresses (at nmap.scanme.org) and stops before DATA, so no message is sent. An open relay is *unrated*.
  - *User enumeration*: tries Nmap's list of common account names with RCPT, VRFY and EXPN. It's off by default on production targets. If the server turns out to be an open relay, accepted names are marked *not reliable*, because such a server accepts any recipient.
  - *EHLO extensions*: lists them, flags *STARTTLS not advertised* (*unrated*; expected on a port that uses TLS from the start, usually 465) and lists AUTH mechanisms to check.
  - A check that didn't run, errored or gave an answer RunBook doesn't recognise is reported as *inconclusive*, never as clean. If the port is closed, the job says nothing was tested.
- **Mail DNS records** looks up a mail domain's MX, SPF (TXT), DMARC (`_dmarc` TXT) and DKIM (`<selector>._domainkey` TXT) records with one `dig` command. It's offered the hostnames in scope, so add the mail domain (such as `example.com`) as a hostname. It sends DNS queries to a resolver (this machine's, or Cloudflare, Google or Quad9), not traffic to the client's servers.
  - SPF: missing, more than one record (permerror), `+all` or `?all`, or no `all` mechanism are *unrated*; `~all` and `-all` are *info*. DMARC: missing, more than one, `p=none` or no valid policy are *unrated*; `pct` below 100, a missing `rua` and `sp` are noted.
  - DKIM selectors aren't published, so RunBook tries 22 common ones. Not finding a key doesn't show the domain has no DKIM: find the selector in a message's `DKIM-Signature` header (`s=`).
  - A query that got no response or SERVFAIL makes that check *inconclusive*, never "no record". If the resolver can't be reached, the job says nothing was checked.
  - dig has no output-file option; RunBook saves its raw output as `dig.txt`.
- **WhatWeb** results are informational: detected technologies and disclosed versions.
- **Web checks** is RunBook's own tool (`bin/runbook-webcheck`, written in Python with only its standard library, so there's nothing to install). It checks one web target for:
  - **Cookies:** each cookie the pages set, flagging a missing `Secure` (on HTTPS), and for session cookies (names such as `session`, `PHPSESSID`, `JSESSIONID`, `token`) a missing `HttpOnly` or `SameSite`, `SameSite=None` without `Secure`, and broken `__Host-` and `__Secure-` prefix rules. CSRF cookies aren't treated as session cookies, because scripts often read them on purpose. A cookie being deleted isn't flagged.
  - **CORS:** sends each page with 5 test `Origin` headers (an arbitrary domain, `null`, a domain that starts with the site's name, one that ends with it, and the site's own `http://` origin), and reports any that `Access-Control-Allow-Origin` trusts. With `Access-Control-Allow-Credentials: true` it's *unrated*; without, *info*.
  - **HTTP methods:** what `OPTIONS` says is allowed (*info*, with a note to check `PUT`, `DELETE` and WebDAV methods by hand), and whether `TRACE` echoes the request (*unrated*).
  - **HTTP to HTTPS redirect:** requests the `http://` version of an `https://` target (`http://host`, port 80) and reports it if it serves the page instead of redirecting to `https://`. That URL is only requested when it's in scope (a hostname or IP entry covers it, a URL entry doesn't), and it's checked against scope and the engagement dates when the job is queued and again when it starts. Otherwise the panel says the check is skipped.
  - **Host header:** sends the page with `Host: runbook-host-check.invalid`, then with `X-Forwarded-Host: runbook-fwd-check.invalid`, and reports either being reflected in the `Location` header or the page (*unrated*), the basis of password-reset and cache poisoning. On by default, off by default on production targets.
  - **security.txt:** `/.well-known/security.txt` and `/security.txt`, flagging one that's missing (*info*) or has expired (*unrated*). Only when the target is the site root.
  - **Pages:** besides the target page, it checks up to 25 (or 100) GET endpoints from the latest finished Katana crawl that covers the target: beneath the target, without query strings, static files, or logout paths (`/logout`, `/logoff`, `/signout`, `/sign-out`, `/log-out`). The panel says which Katana job it uses, or that there isn't one yet. Cookies and CORS are checked on every page; methods, the Host header and the redirect on the target only.
  - **Requests:** only GET, OPTIONS and TRACE, never following redirects, and only on the target's scheme, host and port beneath its path (plus the in-scope `http://` URL). The rate defaults to 5 a second, 2 on production targets. It goes through the engagement's proxy when one is set, including for local addresses.
  - **Evidence:** every request and response (headers, and the start of each body) is written to `webcheck-requests.txt`, numbered, and each finding names the requests that show it. Results are in `webcheck.json`. A check that got no usable response is reported as *inconclusive*, never as clean; if the target can't be reached at all, the job fails and says so.
- **shcheck** checks HTTP security headers. It runs with `-i -x`, so information-disclosure headers (such as `Server` and `X-Powered-By`) and caching headers are reported too.
  - Findings: each missing security header, insecure values (HSTS `max-age=0`, `Referrer-Policy: unsafe-url`, `X-XSS-Protection: 0`, and CSP `'unsafe-inline'` or `'unsafe-eval'`), information-disclosure headers, and lists of the headers that are present and of caching headers. Missing and insecure headers are *unrated* so you can rate them yourself.
  - Options: GET or HEAD (GET is the default because some servers answer HEAD differently), following redirects, reporting deprecated headers (`-k`), and certificate checking.
  - shcheck has no option to write its results to a file; it prints them. RunBook saves the tool's raw output, untouched, as `shcheck.out` in the job folder, and reads the JSON from there. If the target can't be reached, the job says so instead of showing a clean result.
  - It isn't packaged for Kali. Install it with `pipx install shcheck`, or with the Install button on the Tool check page, which uses pipx and needs no sudo. RunBook adds `~/.local/bin` to its PATH so it can find `shcheck.py`.
- **testssl.sh** is only offered `https://` targets, and is given `host:port` rather than the full URL. Kali installs it as `testssl`; `testssl.sh` on PATH also works. Findings keep testssl.sh's own ratings (CRITICAL, HIGH, MEDIUM, LOW; WARN becomes *unrated*), and checks rated OK or INFO aren't listed as findings. Exit codes below 241 mean the scan completed; 241 and above are testssl.sh's own errors, such as failing to connect. `--warnings batch` stops it pausing for confirmation. On production targets, *First only (--ip one)* is selected so it doesn't test every address a host resolves to.
- **Nuclei (network)** runs Nuclei's network (`tcp`), protocol-aware (`javascript`) and TLS (`ssl`) templates against the non-web services Nmap identified, on infrastructure engagements only.
  - **The sweep** is one job with every service in the command: `nuclei -u host:port,host:port,… -type tcp,javascript,ssl …`. So the preview is exactly what runs, and `command.txt` records the list. Every service in it is checked against scope and the engagement dates when the job is queued, and again when it starts. If any service has left scope, or is no longer one Nmap found, the whole job is refused and the reason names that service.
  - **JavaScript templates** speak each service's real protocol (SMB, RDP, SSH, databases), and some try logins. Templates tagged `brute` or `default-login` are left out by default. On production targets they're always left out, whatever the option says.
  - **Always excluded:** templates tagged `dos`, `intrusive` or `fuzz`. The `code` template type, which runs programs on your machine, is never used (`-code` is never passed).
  - **Out-of-band testing** (interactsh) is off by default, as for the web Nuclei module.
  - **Results** are read by the same parser as the web Nuclei module. Each finding's target is the `host:port` it matched, so it lands on the right service, section and map port.
  - **Not covered:** UDP services such as SNMP and IPMI, because Nuclei's network templates are TCP. Web services are left out too, because the web Nuclei module covers those.
  - **Production targets** default to 10 requests a second.
- **CMS scanners** (WPScan, droopescan, JoomScan) are only offered the in-scope web targets where WhatWeb or httpx detected their CMS. That's the same idea as the infrastructure tools only being offered services Nmap identified. A detection on a URL also covers the paths beneath it on the same scheme, host and port. So WordPress found at `https://example.com` covers `https://example.com/blog`, but WordPress found at `/blog` doesn't cover the site root. The page WhatWeb detected it on (for example after a redirect to `/blog/`) is offered too, if it's in scope. Each dropdown says what was detected and by which tool, such as *WordPress (WhatWeb, httpx)*. Until something is detected, the panel says to run WhatWeb or httpx first. A queued job is refused if its target is no longer one where its CMS was detected.
- **WPScan** runs with `--format json --output wpscan.json`. Exit code 5 means it finished and found vulnerabilities, so RunBook accepts exit codes 0 and 5.
  - **Vulnerability data** needs a WPScan API token, which RunBook never puts on the command line. Set `WPSCAN_API_TOKEN` in the environment RunBook runs in, or put `api_token: YOUR_TOKEN` under `cli_options:` in `~/.wpscan/scan.yml`. Without a token, the job's summary says so and an info finding explains it, so a scan with no known vulnerabilities isn't mistaken for a clean result.
  - **Ratings** come from each vulnerability's CVSS score: 9.0 and above is critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, and below 4.0 low. A vulnerability without a CVSS score is *unrated*.
  - **Unrated findings**: an insecure WordPress version, enumerated users, config backups and DB exports, and notable interesting findings such as upload directory listing, debug logs and full path disclosure. Headers, readme, XML-RPC and WP-Cron are *info*.
  - **Defaults return the most without an API token.** Enumerate defaults to `p,t,tt,cb,dbe,bf,u1-50,m1-100`: popular plugins and themes, timthumbs, config backups, DB exports, backup folders, users 1 to 50 and media 1 to 100. Detection, plugin detection and theme detection are *mixed*, which runs WPScan's passive and aggressive checks. The plugin and theme lists come from WPScan's free database. Only their known vulnerabilities need a token. The vulnerable-only choices (`vp`, `vt`) show nothing without one, because WPScan filters the list down to items it has vulnerability data for. The other choices are every known plugin and theme (very slow), WPScan's own `-e` default, a lighter popular-plus-users scan, vulnerable-only, and *Off*. *Off* leaves out `--enumerate`, so WPScan runs only its core checks: WordPress version, active theme and interesting findings. Plugins are not detected with *Off*.
  - **Database**: WPScan needs its database, which is free and needs no token. The *WPScan database* option updates it first by default (`--update`, which downloads from wpscan.com), so the plugin and theme lists stay current. *Don't update* (`--no-update`) is there for offline use. Run is disabled while the database is missing and *Don't update* is chosen. One of the two flags is always passed, so WPScan never stops to ask.
  - **Production targets** default to popular plugins and themes plus users 1 to 10, passive detection, and a 500 ms pause between requests. TLS certificate checks are off by default (`--disable-tls-checks`), as they are for ffuf, so self-signed certificates and Burp work.
  - **Not captured from a real run**: WPScan couldn't be installed where RunBook was developed. Its parser follows WPScan's own JSON output templates, and its test fixture was built from them. Check its first job's results against the raw `wpscan.json`.
- **droopescan** scans Drupal, SilverStripe and Moodle, using its scanner for the CMS that was detected (Drupal if more than one was).
  - **Output**: it has no output-file option, so RunBook saves its JSON output as `droopescan.json`.
  - **Proxy**: it has no proxy option either. With a proxy set on the engagement, the command starts with `env HTTP_PROXY=… HTTPS_PROXY=…`, which its HTTP library reads. The preview still matches the real command, and nothing runs through a shell.
  - **Known vulnerabilities**: droopescan reports versions, modules, themes and interesting URLs, but not vulnerabilities. The job summary reminds you to check the version against the CMS's security advisories.
  - **Production targets** default to the 100 most common module names and one thread.
  - **Install**: it isn't packaged for Kali, and its last release imports two modules that Python 3.12 removed (`imp` and `distutils`). `setup.sh` and the Install button run `pipx install droopescan` and then `pipx inject droopescan zombie-imp setuptools`, which put them back in droopescan's own environment.
- **JoomScan** (OWASP) runs with `--no-report`, because the Kali package writes its reports inside its install folder. RunBook saves its terminal output as `joomscan.out` and reads it.
  - **Reading results**: JoomScan prints a result in yellow and "nothing found" in red. RunBook reads the colours, and falls back to JoomScan's own "not found" messages if there are no colours.
  - **Known core vulnerabilities** are matched on the detected version alone, by a list JoomScan last updated in 2018. So each one is *unrated*, with a note to confirm it.
  - **Other unrated findings**: directory listing, backup, log and config files, debug mode, full path disclosure and user registration. The version, admin page, robots.txt, firewall and components are *info*.
  - **Component enumeration** (`--enumerate-components`) sends a request for each known component, so it's off by default.
- Output stays plain if a tool turns off colour when it isn't talking to a real terminal. RunBook runs tools under a pseudo-terminal to avoid that, and to stop them buffering output.

## Updating RunBook

```bash
git pull
bash setup.sh
```

Then restart RunBook. Make a backup first if you like (see [Backups](#backups)). Your engagements, findings and evidence are kept. When a new version adds fields to the database, RunBook adds them to your existing database automatically when it starts. Bigger changes ship as numbered migrations, which run once, after RunBook saves a copy of your database as `runbook.db.bak-<time>`. Developer notes are at the top of the migrations section in `app/db.py`.

## Adding a tool

Each tool is one file in `modules/`. See [modules/README.md](modules/README.md) for how a module works, plus a complete example.

## Tests

```bash
.venv/bin/python -m pytest -q
```

The tests cover scope matching, every parser (including malformed and empty output, with samples captured from the real tools where possible), option validation, and full runs through the web app. The full runs use stand-in tools from `tests/fakebin`, which print sample output and copy files from `tests/fixtures`. Real tools aren't needed. Web checks is tested for real, against local test sites (a badly and a well configured one, with a self-signed certificate made with `openssl`) and a local proxy, all on 127.0.0.1.

Before using a new or changed module on client work, try it against a practice target such as OWASP Juice Shop:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

Add `127.0.0.1` and `http://127.0.0.1:3000` to a test engagement's non-production scope.

## Project layout

```
app/            portal: routes, job runner, scope checks, templates, static files
modules/        one file per tool
tools/          RunBook's own tools (runbook_webcheck.py)
bin/            launchers for RunBook's own tools (runbook-webcheck), added to RunBook's PATH
tests/          pytest suite, sample tool output, stand-in tools, local test sites
config.example.toml, setup.sh, run.sh
```

`backups/` (backup zips), `results/`, `logs/`, the database and `config.toml` are created when RunBook runs and are excluded from Git.

Stack: Python 3.11+, FastAPI, Uvicorn, SQLite (SQLModel), Jinja2 templates, plain JavaScript. No external web assets are loaded, so it works offline.

## Not built yet

evidence deletion on its own (without deleting the engagement), a Docker image, logging in with a username and password (profiles take headers, or rely on Burp), reporting, retest comparison, notifications by webhook or email, and a "run baseline" sequence.
