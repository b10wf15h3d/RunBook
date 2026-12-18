# RunBook

RunBook is a single-user web portal for the routine checks of a web application test or an external infrastructure test. It runs on your Kali box, and you use it from your laptop's browser through an SSH tunnel.

You set up an engagement with its dates and in-scope targets. Then you run tools one at a time, check each command before it runs, and watch the output live. RunBook keeps the raw output of every job as evidence and parses it into findings you can triage. It handles the repeatable baseline, so you have more time for manual testing.

**Modules:** Nmap, Nmap UDP, httpx, Katana, wafw00f, WhatWeb, shcheck, testssl.sh, Nikto, Nuclei, Feroxbuster and ffuf, plus ssh-audit, SMTP (Nmap's SMTP scripts) and Mail DNS records (SPF, DKIM, DMARC) for infrastructure tests. Services that Nmap finds become targets for the tools that handle them.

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
- **Burp support.** Set an upstream proxy on the engagement and httpx, Katana, wafw00f, WhatWeb, shcheck, testssl.sh, Nikto, Nuclei, Feroxbuster and ffuf send their traffic through it. Nmap can't use a proxy, and its panel says so.
- **Engagement tabs.** Each engagement has four tabs, with a tab bar showing the number of services, findings and unrated findings, a dot when something arrived since you last looked, and the running job with a Stop button:
  - **Run**: the tools, grouped under Discovery, Infrastructure and Web, then the live output and the Jobs list. Click a group's heading to collapse it; a collapsed group lists what each tool is offered, and your browser remembers which groups are collapsed. Jobs shows the latest 10 (with *Show all*) and can be filtered by status.
  - **Services**: what Nmap and httpx found, grouped by host, with filters (TCP or UDP, in scope only, web only, identified only, and a search). *Run a tool on it* opens the Run tab with that tool and service selected; nothing runs until you press Run. Web services show their httpx screenshot.
  - **Map**: in-scope hosts and their open ports as a spider diagram: the scope in the middle, hosts around it, and each host's ports around those. Ports are coloured by kind (web service, a service a RunBook tool handles, another identified service, or a dashed `?` guess), UDP links are dashed, and a red badge counts the findings on a port (leaving out *info* and false positives). Click a port for its details, tools and links to Services and Findings; click a host to focus on it (it fans its ports out and the rest fades). Hosts with more than 8 ports start collapsed on maps of four or more hosts: click one to open it. Filters: TCP, UDP, hide `?` guesses, only hosts with issues; *grouped by subnet* clusters hosts by /24 (or by domain for hostnames). Drag to pan, scroll to zoom, and download the map as SVG or PNG for a report. It's drawn in the browser with no external libraries, so it works offline.
  - **Findings**: filter by severity (*info* is hidden until you ask for it), triage state, tool and target, search, and group by target. Tick several findings to set their triage state together; bulk changes are recorded in the activity log. Filters are kept in the page address, so a filtered view survives a reload and can be bookmarked.
- **Activity logs.** Each engagement has its own log of scope changes, jobs and triage changes, as an evidence trail. App-wide events (tool installs, deleted engagements, Stop everything) go to a separate **App activity** page, linked from the engagements list and the Tool check page, so one client's log never mentions another engagement.
- **Deleting an engagement.** Use the **Delete** button next to the engagement on the engagements list, or open *Delete engagement* at the bottom of the engagement page. Either way, type the engagement's name to confirm. This removes its scope, jobs, findings, notes, discovered services and activity log from RunBook. Raw evidence on disk is **kept** unless you tick the box to delete it. Even then, only the job folders RunBook created are removed, never other files in the results folder. Deleting is refused while one of the engagement's jobs is queued or running. An "engagement deleted" entry is kept on the App activity page.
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
4. checks for every testing tool and, after one confirmation, installs the missing ones with apt: `nmap httpx-toolkit katana whatweb wafw00f testssl.sh nikto nuclei feroxbuster ffuf ssh-audit bind9-dnsutils chromium seclists pipx`. It then installs shcheck with pipx and downloads Nuclei's templates.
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

Open **Tool check** in the top bar before using RunBook on client work, and again after updating Kali. For each module it shows:

- **Installed:** whether the tool is on PATH, and where.
- **Version:** the installed version.
- **Flags RunBook uses:** RunBook runs the tool's help command and looks for every option its module passes. *Not found* usually means the option was renamed or removed in your version, so that module's command may fail until the module is updated.
- **Install:** for a tool that's missing, an Install button (see below), or the command to run in a terminal.

There's also an **Environment** section: whether the results folder is writable, how many wordlists each wordlist folder has, whether RunBook is running as root, whether Chromium is installed (for httpx screenshots and Katana's headless mode), and whether Nmap SYN and UDP scans are available. If they aren't, it has a **Set capabilities** button.

### Installing missing tools

RunBook runs as your normal user, so it can't install packages by itself. When you run `setup.sh` in a terminal, it asks whether RunBook may install missing tools. If you answer yes, it adds `/etc/sudoers.d/runbook-installs`, a sudo rule that lets your user run only these commands without a password:

- `apt-get update`
- `apt-get install -y` followed by one of: `nmap httpx-toolkit katana wafw00f whatweb testssl.sh nikto nuclei feroxbuster ffuf ssh-audit bind9-dnsutils chromium seclists pipx`
- `setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap`, exactly, for the Set capabilities button

A rule added by an older RunBook doesn't include the newer packages or the `setcap` command; run `bash setup.sh --sudo-rule` to update it.

With the rule in place, each missing tool on the Tool check page has an **Install** button, and so does SecLists if its wordlists are missing. The install runs in the background, one at a time, with its output shown on the page. It's saved to `logs/installs/` (RunBook's own logs, kept apart from client evidence) and recorded on the App activity page. The page only ever installs those packages. shcheck is the exception: it isn't a Kali package, so its Install button runs `pipx install shcheck` as your user, which needs no sudo. If pipx itself is missing, the page offers to install it first.

Without the rule, the page shows the `sudo apt install` command to copy into a terminal instead. To remove the rule later:

```bash
sudo rm /etc/sudoers.d/runbook-installs
```

## Using it

1. Select **New engagement**. Enter the dates, then the targets from the statement of work, one per line, in the production or non-production box. Or use **Upload .txt** under either box to add targets from a plain `.txt` file with one target per line. Only `.txt` files are accepted (up to 1 MB). Blank lines, `#` comments and targets already listed are skipped. Uploaded targets are added to the box for you to check, and every target is validated when you save.
2. On the engagement page, use **Check** in the scope bar to confirm a target is treated as you expect.
3. Run **Nmap** against a hostname or IP. The web services it finds appear on the **Services** tab, and in-scope ones are added to the target dropdowns of the web modules. Then run **httpx** on the same host to confirm which of them actually answer HTTP. Each web target in the dropdowns then shows httpx's result, such as *HTTP 200 · Customer Portal* or *no HTTP response*.
4. Run **wafw00f** against a web target before the heavier tools. If it finds a WAF, the other web modules show a warning for that target.
5. Run **Katana**, **WhatWeb**, **shcheck**, **testssl.sh**, **Nikto**, **Nuclei**, **Feroxbuster** and **ffuf** against the web targets. Check each command preview first.
6. Triage the findings on the **Findings** tab, and use the evidence links to check them against the raw output.

On an **External infrastructure** engagement, run Nmap with service detection on (and *All ports* if services may be on unusual ports). The Infrastructure tools are then offered the services Nmap identified, and the Web tools the web services it found, plus any URLs in scope. Use **Run on all** to cover every discovered service of a kind.

### Engagement types

Choose the type when you create the engagement. Tools are grouped under headings on the engagement page:

| Type | Groups shown | Web tools are offered |
|---|---|---|
| Web application | Discovery, Web | URLs in scope, `http://` and `https://` on each in-scope hostname and IP, and in-scope web services Nmap or httpx find |
| External infrastructure | Discovery, Infrastructure, Web | URLs in scope, and in-scope web services Nmap or httpx find. Nothing is guessed: no `http://` or `https://` on in-scope hostnames and IPs |

- **Discovery:** Nmap, httpx. **Web:** Katana, wafw00f, WhatWeb, shcheck, testssl.sh, Nikto, Nuclei, Feroxbuster, ffuf. **Infrastructure:** ssh-audit, SMTP, Mail DNS records, and on infrastructure engagements a second testssl.sh panel for non-web TLS services.
- On an External infrastructure engagement with no URLs in scope, the Web group shows *Run Nmap first. Web tools appear here once web services are found.* until Nmap finds an in-scope web service. The panels appear by themselves when the Nmap job finishes. A URL you add to scope (for example a virtual host such as `https://portal.example.com`, which a scan of its IP won't find) is offered to the web tools straight away.
- The server refuses a tool that isn't in the engagement's type, when the job is queued and again when it's due to start.
- You can change the type later under **Edit engagement**. Jobs, findings and discovered services are kept; only the tools offered change. A queued job that no longer fits the new type (or whose target is no longer offered) is refused when it's due to start. The change is recorded in the activity log.
- Engagements created before types existed are Web application engagements.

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

## Evidence folders

```
results/<engagement>-<id>/<module>/<YYYY-MM-DD_HHMMSS>_job<id>/
  command.txt     the exact command that ran
  versions.txt    tool version, and SHA-256 of any wordlist used
  stdout.log      full terminal output, timestamped, colour codes removed
  nmap.xml ...    the tool's own output files, unmodified
  findings.json   RunBook's parsed findings, kept separate from the raw output
```

Re-running a test always creates a new folder. You can set a different results folder per engagement, for example a folder where you already keep client evidence. Results, logs and the database are excluded from Git by `.gitignore`.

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
- **shcheck** checks HTTP security headers. It runs with `-i -x`, so information-disclosure headers (such as `Server` and `X-Powered-By`) and caching headers are reported too.
  - Findings: each missing security header, insecure values (HSTS `max-age=0`, `Referrer-Policy: unsafe-url`, `X-XSS-Protection: 0`, and CSP `'unsafe-inline'` or `'unsafe-eval'`), information-disclosure headers, and lists of the headers that are present and of caching headers. Missing and insecure headers are *unrated* so you can rate them yourself.
  - Options: GET or HEAD (GET is the default because some servers answer HEAD differently), following redirects, reporting deprecated headers (`-k`), and certificate checking.
  - shcheck has no option to write its results to a file; it prints them. RunBook saves the tool's raw output, untouched, as `shcheck.out` in the job folder, and reads the JSON from there. If the target can't be reached, the job says so instead of showing a clean result.
  - It isn't packaged for Kali. Install it with `pipx install shcheck`, or with the Install button on the Tool check page, which uses pipx and needs no sudo. RunBook adds `~/.local/bin` to its PATH so it can find `shcheck.py`.
- **testssl.sh** is only offered `https://` targets, and is given `host:port` rather than the full URL. Kali installs it as `testssl`; `testssl.sh` on PATH also works. Findings keep testssl.sh's own ratings (CRITICAL, HIGH, MEDIUM, LOW; WARN becomes *unrated*), and checks rated OK or INFO aren't listed as findings. Exit codes below 241 mean the scan completed; 241 and above are testssl.sh's own errors, such as failing to connect. `--warnings batch` stops it pausing for confirmation. On production targets, *First only (--ip one)* is selected so it doesn't test every address a host resolves to.
- Output stays plain if a tool turns off colour when it isn't talking to a real terminal. RunBook runs tools under a pseudo-terminal to avoid that, and to stop them buffering output.

## Updating RunBook

```bash
git pull
bash setup.sh
```

Then restart RunBook. Your engagements, findings and evidence are kept. When a new version adds fields to the database, RunBook adds them to your existing database automatically when it starts. Bigger changes ship as numbered migrations, which run once, after RunBook saves a copy of your database as `runbook.db.bak-<time>`. Developer notes are at the top of the migrations section in `app/db.py`.

## Adding a tool

Each tool is one file in `modules/`. See [modules/README.md](modules/README.md) for how a module works, plus a complete example.

## Tests

```bash
.venv/bin/python -m pytest -q
```

The tests cover scope matching, every parser (including malformed and empty output, with samples captured from the real tools where possible), option validation, and full runs through the web app. The full runs use stand-in tools from `tests/fakebin`, which print sample output and copy files from `tests/fixtures`. Real tools aren't needed.

Before using a new or changed module on client work, try it against a practice target such as OWASP Juice Shop:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

Add `127.0.0.1` and `http://127.0.0.1:3000` to a test engagement's non-production scope.

## Project layout

```
app/            portal: routes, job runner, scope checks, templates, static files
modules/        one file per tool
tests/          pytest suite, sample tool output, stand-in tools
config.example.toml, setup.sh, run.sh
```

Stack: Python 3.11+, FastAPI, Uvicorn, SQLite (SQLModel), Jinja2 templates, plain JavaScript. No external web assets are loaded, so it works offline.

## Not built yet

tools for UDP services (such as SNMP and IKE), more infrastructure modules (such as FTP and RDP), a built-in security headers and cookie check, per-target authentication (session cookies or headers), evidence export and deletion, a Docker image, reporting, retest comparison, notifications, and a "run baseline" sequence.
