```
   ____ _               _    ____  ____  _          _ _
  / ___| |__   ___  ___| | _|___ \/ ___|| |__   ___| | |
 | |   | '_ \ / _ \/ __| |/ / __) \___ \| '_ \ / _ \ | |
 | |___| | | |  __/ (__|   < / __/ ___) | | | |  __/ | |
  \____|_| |_|\___|\___|_|\_\_____|____/|_| |_|\___|_|_|

            😇  by Salvatore Bova

  Detection-only vulnerability checks -- no exploitation, evidence only.
```

<div align="center">

# Check2Shell

**A modular vulnerability *checking* framework. It checks, it never exploits.**

Pick a check `msfconsole`-style, set a target, get a verdict, the evidence behind it,
and an explicit list of what that verdict still rests on.

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](#requirements)
[![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-brightgreen)](#requirements)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Checkers](https://img.shields.io/badge/checkers-16-orange)](#the-checkers)
[![Exploits](https://img.shields.io/badge/exploits-0-lightgrey)](#the-two-rules)

[Quick start](#quick-start) ·
[Verdicts](#verdicts) ·
[Checkers](#the-checkers) ·
[Write your own](#writing-a-checker) ·
[CLI reference](#command-line-reference)


</div>

> [!CAUTION]
> **Authorized use only.** Run it only against systems you own or have written
> permission to test. The licence covers the code; it does not grant permission
> to test anything.

---

## Highlights

- **Observation only.** Banners, version strings, headers, build identifiers and harmless differential responses. No payloads, ever.
- **Evidence vs. assumptions.** Every finding separates what was *seen* from what is *still open*.
- **Actionable next steps.** Where a safe, read-only command settles an open condition, the finding prints it.
- **Errs toward false positives.** A target claiming to be patched is reported for review, not silently dismissed.
- **Zero dependencies.** Standard library only: drop it on a jump host without a package manager.
- **Built for ranges.** CIDR, ranges and target files, a thread pool with a per-host limit, a reachability pre-check and a global deadline.
- **Thresholds live in data.** Every version boundary sits in `versions.json` with its source and confidence level.
- **Burp-friendly.** One `-x` flag routes every HTTP check through your proxy.
- **Correlatable.** Every HTTP request carries one `X-Check2Shell-Probe` token per run, so the target's owners can find your scan in their own logs.

---

## Table of contents

- [The two rules](#the-two-rules)
- [Reading the output](#reading-the-output)
- [Requirements](#requirements)
- [Install](#install)
- [There is no build step](#there-is-no-build-step)
- [Quick start](#quick-start)
- [Verdicts](#verdicts)
- [Command-line reference](#command-line-reference)
- [Console reference](#console-reference)
- [Targets](#targets)
- [Parallelism, pre-check, deadline](#parallelism-pre-check-deadline)
- [Proxy](#proxy)
- [Correlation header](#correlation-header)
- [Exit codes](#exit-codes)
- [Version thresholds live in data](#version-thresholds-live-in-data)
- [The checkers](#the-checkers)
- [Writing a checker](#writing-a-checker)
- [Testing a checker](#testing-a-checker)
- [Project layout](#project-layout)
- [Licence](#licence)

---

## The two rules

Everything else in this project follows from two decisions.

### 1. It checks, it never exploits

No code execution, no writes, no exfiltration, no denial of service. Only what
an ordinary client could observe: banners, version strings, headers, bundled
build identifiers, harmless differential responses. A tool that pops a shell to
prove a point is a different kind of tool, and this is not it.

<details>
<summary><b>Concretely, across the whole checker set</b></summary>

<br>

- no serialized objects (vBulletin, Java);
- no `class.module.classLoader…` parameters (Spring4Shell);
- no `spring.cloud.function.routing-expression` header, with any value;
- no multi-megabyte Brotli stream;
- no `${script:…}` interpolation (Text4Shell);
- no Range requests, no WinSxS traversal, no Unicode line-separator gadgets (IIS);
- no Base64 crafted to corrupt memory (Java).

</details>

### 2. It errs toward false positives

A finding you discard costs a reviewer a minute; a host you miss costs the
engagement. So a target claiming to be patched is **reported, not dismissed**:
a banner, a bundled version string or an error-page footer is the target
describing itself, and it can be stale, proxied, spoofed or overridden by a
distro backport that keeps the old number. Those come back as `potential` at
`low` severity: visible for review, without drowning the real findings.

That verdict surprises a first-time reader, so a run that produced one says why
and names the switch, right after the summary:

```
[*] 1 checks run | potential=1 | 1 condition left to check
[*] 1 host is reported at 'low' only because it claims to be patched and nothing
    corroborates it. That is by design: the version came from the target itself.
    Use --trust-self-reported, or 'setg TRUST_SELF_REPORTED true' in the
    console, to close it instead.
```

The note appears only when the run actually produced such a verdict, and goes
quiet once the switch is set.

A `not_vulnerable` verdict is reserved for conclusions that do **not** depend on
the target's own claims:

| closed because | example |
|---|---|
| the stack is absent | no sign of PHP, of RSC, of Spring |
| the code path cannot exist | a CLR 2.0 pool cannot run the System.Web 4.x flaw; JDK 8 has no `Module` class |
| it was measured on the host | `java -version` and `/proc/cpuinfo`; a jar's `MANIFEST`; the installed FortiClient version |
| the thing was observed directly | the security headers are genuinely present; the TLS handshake succeeded |

```mermaid
flowchart TD
    A([Observation]) --> B{Defect itself<br/>observed?}
    B -- yes --> V[vulnerable]
    B -- no --> C{Version or config<br/>in affected range?}
    C -- yes --> P[potential]
    C -- no --> D{Ruled out independently<br/>of the target's claims?}
    D -- yes --> N[not_vulnerable]
    D -- no --> L[potential, low<br/>self-reported fix]

    style V fill:#d73a49,color:#fff,stroke:#d73a49
    style P fill:#e36209,color:#fff,stroke:#e36209
    style L fill:#0598bc,color:#fff,stroke:#0598bc
    style N fill:#28a745,color:#fff,stroke:#28a745
```

---

## Reading the output

Every finding separates **what was observed** from **what is still open**:

```
[?] web/php2shell -> potential (critical): PHP 8.4.20 falls in the affected range
      + evidence: 8.4.20 from header x-powered-by on /: 8.4.20 < 8.4.27 (branch 8.4)
      + evidence: likely runtime: mod_php
      ? to check: a distro patch that fixes the issue without changing the version number
        $ php -v; (dpkg -l php* 2>/dev/null || rpm -qa 'php*')
      ? to check: that the banner reflects the build actually serving requests
        $ php -i | grep -E '^(PHP Version|Server API)'
      ? to check: reachability of an endpoint that accepts multipart uploads

[*] 1 check run | potential=1 | 3 conditions left to check (2 with a command)
```

| marker | colour | meaning |
|:---:|:---:|---|
| `+ evidence` | green | facts the tool saw, each one re-checkable by hand |
| `? to check` | yellow | conditions the verdict rests on that nobody has confirmed |
| `$ …` | cyan | a command that settles the condition above it, built against the actual target |

A positive finding always prints its open conditions: a finding whose open
conditions are hidden reads as more certain than it is. Severity is coloured by
level (critical bold red, high red, medium yellow, low cyan) and the run closes
with how many conditions remain.

The markers are **labelled** differently as well as coloured, so `--no-color`,
a piped log and colour-blind readers lose nothing. In JSON they are separate
fields: `evidence` is a list of strings, `to_verify` a list of
`{"text": …, "command": …}`.

Two rules hold for every command. They are **confirmation** steps, never the
exploit: where settling a condition would mean exploiting the target, the
command reads code or configuration instead (`grep -rn "author__not_in"
wp-content/`, `java -XX:+PrintFlagsFinal -version | grep UseAVX`,
`grep -A2 'react-server-dom' package-lock.json`). And they are **read-only**:
nothing installs, downloads, writes or restarts anything. A
`mvnw dependency:tree` was replaced by a `grep` of the build files for exactly
that reason, since it would have populated `~/.m2` and run a build tool on
someone else's host. Where no safe command exists there is none.

> [!TIP]
> A `vulnerable` verdict usually carries no `to check` lines at all: the defect
> itself was observed, not inferred from a version. So across checkers,
> **more yellow means more inference**.

---

## Requirements

| | |
|---|---|
| **Python** | 3.10 or newer. Developed and tested on 3.13/3.14. |
| **Mandatory dependencies** | **none**, standard library only. |
| **Optional** | `cryptography >= 42`, which lets `network/tls_config` read the expiry date of certificates it cannot validate (self-signed, internal CA). Without it that one figure is omitted; nothing else changes. |
| **OS** | Any. The `MODE=local` agent checks read `/proc` and are Linux-specific; `misc/forti2shell` also understands macOS plists and the Windows registry. Everything else is portable. |

The stdlib-only rule is deliberate: a checker you can drop onto a jump host
without a package manager is worth more than one with a tidy dependency tree.

```bash
python3 --version                # must print 3.10 or newer
pip install 'cryptography>=42'   # optional, only for certificate expiry
```

---

## Install

Three ways, in increasing order of commitment.

### 1. Run it from the directory (no install)

```bash
git clone https://github.com/Saso995/check2shell.git
cd check2shell
./c2s -l
```

`./c2s` is a launcher that puts the repo on `sys.path` and calls the CLI. This
is the mode to use while writing checkers. Equivalent, without the launcher:

```bash
python3 -m check2shell -l
```

### 2. Editable install (console script, edits still live)

```bash
pip install -e .
check2shell -l        # or: c2s -l
```

With `-e`, the installed command points at your working copy: edit a checker
and the next run picks it up. No reinstall, no build.

### 3. Regular install

```bash
pip install .
```

Use this for a frozen copy on a jump host. After this, edits to the source tree
have no effect until you reinstall.

Both install modes expose two identical entry points, `check2shell` and `c2s`,
and ship `check2shell/data/versions.json` with the package (declared as
`package-data` in `pyproject.toml`).

<details>
<summary><b>A virtualenv, if you want one</b></summary>

<br>

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[tls]'       # with the optional certificate support
```

</details>

---

## There is no build step

Nothing in this project is compiled, so there is nothing to rebuild after a
change.

| after you… | you need to… |
|---|---|
| edit a checker, running via `./c2s` or `python3 -m check2shell` | nothing. The next run reads the file. |
| edit a checker, with `pip install -e .` | nothing, same reason. |
| edit a checker, with a plain `pip install .` | `pip install .` again: that copy is frozen. |
| add a new checker file | nothing. The registry discovers it by walking the `checkers` package; there is no list to update. |
| edit `data/versions.json` | nothing for a new process. Inside a running console, `reload`. |
| edit a `core/` module while a console is open | restart the console. `reload` re-imports checkers, not the core. |

Python writes `__pycache__/` directories next to the sources. They are a cache,
never a build artifact: deleting them is always safe and never necessary.

While iterating on a checker, the console loop is faster than restarting:

```
c2s > use web/php2shell
c2s > set TARGET http://127.0.0.1:8912
c2s > run
          ... edit the file in your editor ...
c2s > reload
c2s > run
```

---

## Quick start

```bash
./c2s -l                                   # list the checkers
./c2s                                      # interactive console
./c2s -t example.com -a                    # every checker against one target
./c2s -t 10.0.0.5 -c network/ssh_banner -o PORT=2222
./c2s -t example.com -a --json report.json # machine-readable report

# multi-host: CIDR, ranges, files, several -t at once
./c2s -t 10.0.0.0/24 -a -w 32
./c2s -T targets.txt -t extra.example.com -a --json report.json

# a 10-minute budget over a /24: remaining jobs become 'skipped'
./c2s -t 10.0.0.0/24 -a -w 32 -d 600

# route the HTTP checks through Burp
./c2s -t host -a -x http://127.0.0.1:8080

# show where every version threshold came from
./c2s --show-versions
```

---

## Verdicts

| status | meaning |
|---|---|
| 🔴 `vulnerable` | the defect itself was observed |
| 🟠 `potential` | a version or configuration places the target in range, or the target's own claim of being patched is uncorroborated |
| 🟢 `not_vulnerable` | ruled out independently of the target's claims |
| ⚠️ `error` | the check started but could not complete (unreachable, TLS failure, malformed version data) |
| ⏭️ `skipped` | not run: missing options, host dropped by the pre-check, deadline expired, `Ctrl-C`, or a mode that does not apply |

Severity (`critical` … `info`) is carried only by positive findings. An `error`
or a `skipped` is not a finding and is never classified.

---

## Command-line reference

<details open>
<summary><b>Flags</b></summary>

<br>

```
-t, --target SPEC        target: host, URL, CIDR, range 10.0.0.5-20, @file (repeatable)
-T, --targets-file FILE  file with one target per line (# for comments)
-c, --checker NAME       run a single checker and exit
-a, --all                run every checker against the targets
-f, --filter TERM        with --all: limit to checkers matching this term
-o, --option K=V         extra option for the checker (repeatable)
-l, --list               list the checkers and exit
-L, --load DIR           load checkers from an external directory (repeatable)
    --json FILE          write the JSON report to FILE ('-' = stdout)
-w, --workers N          checks in parallel (default 16)
    --per-target N       simultaneous checks against a single host (default 4)
-d, --deadline SEC       total budget for the run; remaining jobs become 'skipped'
    --no-precheck        do not probe host reachability before the checks
    --probe-timeout SEC  TCP probe timeout (default 2.0)
-x, --proxy URL          route the HTTP checks through a proxy
    --fail-on LEVEL      none|low|medium|high|critical|vulnerable (default medium)
    --trust-self-reported
                         accept a target's own claim of being patched
    --show-versions      print the version thresholds and their provenance
    --no-color           disable ANSI colours
```

</details>

Every checker also accepts three common options via `-o`:

| option | default | meaning |
|---|---|---|
| `TARGET` | (none) | required; normally set by `-t` |
| `TIMEOUT` | `10.0` | network timeout in seconds |
| `TRUST_SELF_REPORTED` | `false` | treat a target's claim of being patched as conclusive (also `--trust-self-reported`) |

Per-checker options are listed by `info <name>` in the console.

---

## Console reference

<details>
<summary><b>All console commands</b></summary>

<br>

| command | what it does |
|---|---|
| `list [filter]`, `ls`, `show` | list the checkers |
| `search <term>` | search by name, description or CVE |
| `use <name>` | select a checker (partial names resolve if unambiguous) |
| `info [name]`, `options` | metadata and options |
| `set OPTION value` | set an option on the current checker |
| `setg OPTION value` | set a global option, propagated to every checker |
| `unset OPTION` | drop a global option |
| `targets [add\|set\|load\|clear] <spec>` | manage the multi-host list |
| `threads <n> [per-host]` | parallelism (default 16, max 4 per host) |
| `deadline <sec\|off>` | total budget for a `runall` |
| `precheck [on\|off]` | reachability probe before the checks |
| `proxy <url\|off>` | route the HTTP checks through a proxy |
| `probe [token\|new\|off]` | the per-run correlation header sent with every request |
| `run`, `check`, `exploit` | run the current checker (all three are the same thing) |
| `runall [filter]` | run the checkers against every target, in parallel |
| `results` | everything run in this session |
| `export report.json` | save the session results as JSON |
| `reload` | re-read the checkers from disk |
| `back` | deselect the current checker |
| `help [command]` | the console's own help |
| `exit`, `quit` | leave |

</details>

> [!NOTE]
> `exploit` is an alias for `run` purely as a concession to msfconsole muscle
> memory. It still only ever checks.

---

## Targets

Anywhere a target is accepted (`-t`, `targets add`, lines of an `@file`) these
specs apply, and they combine:

| spec | expansion |
|---|---|
| `example.com`, `10.0.0.5` | single host |
| `https://host:8443/app` | URL, passed through as-is |
| `10.0.0.0/24` | the subnet's usable hosts |
| `10.0.0.5-20` | last-octet range |
| `a.com,b.com` | comma-separated list |
| `@targets.txt` | file, one spec per line, `#` for comments |

Duplicates are removed while order is preserved. An expansion beyond **4096
targets** is refused rather than accidentally launched against half the internet
(`EXPANSION_LIMIT` in `core/targets.py`).

---

## Parallelism, pre-check, deadline

`runall` and batch mode build the *target × checker* matrix and run it on a
`ThreadPoolExecutor`. Every job gets a **fresh instance** of the checker, so
checkers stay written synchronously and need not think about thread safety.

- `-w / --workers` (default 16): total simultaneous jobs.
- `--per-target` (default 4): simultaneous jobs **against the same host**,
  enforced by a per-target semaphore. This avoids tripping rate limits or a WAF
  on one customer even when the pool is large.
- `Ctrl-C` stops accepting new jobs, does not wait for the rest and reports them
  as `skipped`; results already gathered stay in the session and can be
  exported.

### Reachability pre-check

Before launching *N* checkers against each host, the runner performs **one TCP
handshake per host** (`--probe-timeout`, default 2s). Hosts that do not answer
are skipped with the probe's reason instead of accumulating one timeout per
checker.

| scenario | with probe | without |
|---|:---:|:---:|
| 3 dead hosts + 1 live | **3.1 s** | 10.1 s |

The ports probed are derived from the `PORT` option defaults of the selected
checkers, plus 443/80/22, so a new checker on 8080 gets probed on 8080 without
touching `core/reach.py`. A target with an explicit port is probed only there.

Disable with `--no-precheck` / `precheck off` for hosts that filter everything
except an unexpected port, or behind a proxy where a direct TCP connection is
not representative. With a single target the probe is skipped anyway: it would
save nothing and the checker reports the error with more detail.

### Global deadline

`-d / --deadline <sec>` sets a budget for the whole run. Once it expires no
further job starts and the remaining ones appear in the report as `skipped` with
the reason. **The matrix stays complete**, so you can see what was not checked
instead of having silent gaps.

A check *already running* is not killed midway (the stdlib sockets are
synchronous), but its `TIMEOUT` is lowered to the time remaining, so the overrun
is bounded by that. Measured: a 1s deadline over a 3s run returned in 1.21s.

With several targets the output prints only positive findings and closes with a
per-host table ordered by worst severity. `results` always shows everything.

---

## Proxy

`-x / --proxy URL` (or `proxy <url>` in the console) routes every HTTP check
through a proxy, usually Burp, so an engagement has one record of what the tool
sent.

It is a transport setting, not a per-checker one: set once, `core/http.py` picks
it up, no checker needs to know. Two consequences worth stating:

- **Socket-level checks go direct.** The SSH banner, the TLS handshake, the ALPN
  negotiation and the reachability probe speak raw TCP and cannot traverse an
  HTTP proxy. A SOCKS proxy would need a third-party module, which this project
  deliberately does not depend on.
- **`http_proxy` in the environment is ignored.** urllib would otherwise pick it
  up silently; a run only ever goes through a proxy you asked for.

---

## Correlation header

Every HTTP request of a run carries the same token:

```
X-Check2Shell-Probe: c2s-0fab3e06
```

One token per **run**, not per request. That is the whole point: the people who
own the target can grep their access logs for a single string and see exactly
which requests were this scan. On an authorized engagement it turns "was that
you?" into a one-command answer, and it costs one header.

The token is announced when the run starts and recorded in the JSON report, so
the deliverable itself says what to grep for:

```json
"probe_header": { "X-Check2Shell-Probe": "c2s-0fab3e06" }
```

| | |
|---|---|
| `--probe-token TOKEN` | pin the value, e.g. a ticket number the client already has |
| `--no-probe-header` | omit the header |
| `probe [token\|new\|off]` | the same, from the console |

It applies to HTTP checks only: the socket-level checks (SSH banners, TLS
handshakes, ALPN, the reachability probe) carry no HTTP headers, so those
connections cannot be tagged. A checker's own headers never collide with it,
which a full 16-checker run across three targets confirms: 186 requests, one
token, none missing it.

---

## Exit codes

Because the tool errs toward false positives, almost every version-based finding
is a `potential`, so **severity, not status, is the useful gate**:

```bash
./c2s -t 10.0.0.0/24 -a --fail-on medium      # default: low findings do not fail
./c2s -t host -a --fail-on critical           # only the loudest
./c2s -t host -a --fail-on vulnerable         # only confirmed findings
./c2s -t host -a --fail-on none               # never fail
```

`--fail-on medium` is the default, which is what keeps a self-reported "patched"
(`potential` at `low`) from breaking every build while a real
`potential (critical)` still does. `2` means a usage error; `0` otherwise.

---

## Version thresholds live in data

Detection logic is stable: how to read an error-page footer, which axes a CVE
has. Version boundaries are not: they get corrected, backported and superseded.
So every threshold lives in `check2shell/data/versions.json`, and a stale number
is a data fix rather than a code change.

Each table carries its own provenance, and that field is not decoration:

| confidence | meaning |
|---|---|
| `advisory` | from the vendor advisory or upstream release notes |
| `empirical` | derived from observing a vulnerable and a patched instance |
| `unconfirmed` | plausible, but not verified against any source |

> [!IMPORTANT]
> **A verdict resting on a non-`advisory` table says so in its own report**, as a
> `? to check` line. Correct the number, set `confidence` to `advisory`, and that
> line disappears on its own. A table added for a new checker starts
> `unconfirmed` until someone does that work.

```bash
./c2s --show-versions      # every table, least trustworthy first, with sources
```

21 of the **22 tables** ship as `advisory`, each naming the advisory, release
note or vendor bulletin it came from. The one exception is deliberate:
`wp2shell`'s 6.8 branch, where the sources disagree (see the checker notes).
`--show-versions` is the honest answer to "how much of this is verified".

Point `CHECK2SHELL_VERSIONS=/path/to/versions.json` at your own file to override
the shipped one, useful for keeping a team table ahead of the repo. A missing,
malformed or incomplete file fails **loudly**: the checker returns
`Status.ERROR` naming the table and the problem, never falling back to a
built-in default nobody can see.

---

## The checkers

```bash
./c2s -l
```

### Web

| checker | reference | what it observes |
|---|---|---|
| `web/react2shell` | CVE-2025-55182 (CVE-2025-66478 is a duplicate) | Next.js headers, `/_next/` endpoints, RSC markers, and the deployed build from `window.next={version,appDir}` in the client bundles |
| `web/php2shell` | CVE-2026-109618 / 109619 | every PHP version string advertised (`X-Powered-By`, `Server`, `phpinfo()`), pre-release suffixes, EOL branches, likely SAPI |
| `web/brotli2shell` | CVE-2026-111497 | whether the server *decompresses* inbound Brotli (two-byte differential), Node/Envoy/ASP.NET Core hints, ingestion endpoints, Node version |
| `web/nemesiis` | CVE-2026-142748 | IIS + ASP.NET 4.x, and the System.Web build from the error-page footer, compared per servicing branch |
| `web/iis2bleed` | CVE-2026-145705 | IIS + HTTP/2 negotiated over ALPN (no HTTP/2 traffic sent) + presence of `__VIEWSTATE` |
| `web/vbulletin2shell` | CVE-2026-137330 | version from the meta generator / `SIMPLEVERSION`, older-release floor, existence of `/ajax/render/contententry_editor` |
| `web/spring4shell` | CVE-2022-22965 | Framework version (Actuator or markup), JDK version, WAR-on-Tomcat vs Boot JAR |
| `web/spring_cloud_function` | CVE-2022-22963 | whether `/functionRouter` is mapped (plain GET), Spring Cloud Function artefacts and version |
| `web/wp2shell` | CVE-2026-63030 + CVE-2026-60137 | WordPress version (meta generator, feed, `?ver=`), and whether `/wp-json/batch/v1` is routed, read from the REST error code |
| `web/security_headers` | (hygiene) | missing or weak HTTP security headers |
| `web/exposed_vcs` | CWE-527 | `.git`/`.svn`/`.hg` metadata reachable over HTTP |

### Host-side (agent)

| checker | reference | what it observes |
|---|---|---|
| `misc/java2shell` | CVE-2026-114938 | Java stack; with `MODE=local`, the JDK version, the `avx512_vbmi` CPU flag and the `UseAVX` / `UseBASE64Intrinsics` flags of running JVMs |
| `misc/text4shell` | CVE-2022-42889 | `MODE=local`: `commons-text-*.jar` on the classpath and JSR-223 engines; `MODE=logs`: attempt patterns in logs |
| `misc/forti2shell` | CVE-2026-121529 | `MODE=local`: installed FortiClient version (macOS plist, Windows registry/filesystem) |

### Network

| checker | reference | what it observes |
|---|---|---|
| `network/tls_config` | RFC 8996 | deprecated TLS protocols accepted, certificate nearing expiry |
| `network/ssh_banner` | CWE-200 | SSH server version from the handshake banner |

### Notes that matter in the field

<details>
<summary><b><code>web/wp2shell</code>: the route, not the desync</b></summary>

<br>

The chain needs both flaws: the `author__not_in` injection, which alone requires
an authenticated user, and the batch route confusion that opens an
unauthenticated path to it. The route confusion exists only on 6.9 and 7.0, so
the branch decides how loud the finding is.

Whether the batch endpoint is routed is read without sending anything it acts
on. It only accepts POST, so a plain GET cannot be processed, and WordPress
separates the cases in its own error code: `rest_no_route` (404) when the route
is absent, `rest_invalid_method` (405) when it exists and refused the verb. Both
spellings are probed, `/wp-json/batch/v1` and `/?rest_route=/batch/v1`. A 403 is
reported as *blocked by a filter*, not as absent: a WAF rule and a missing route
are different facts.

That is weaker than the public checkers, which post a crafted batch body and
read `block_cannot_read` against `rest_term_invalid` to tell patched from
vulnerable. Theirs answers a question this one cannot, whether the endpoint
actually desynchronises, so that request is **printed as the next step rather
than sent**:

```
? to check: that the endpoint actually desynchronises: this probe proves only
            that the route is registered
  $ curl -sS -X POST 'https://target/wp-json/batch/v1' \
      -H 'Content-Type: application/json' -d '{"requests":[…]}' \
      | grep -oE 'block_cannot_read|rest_term_invalid'
```

One table here is deliberately **not** advisory. Two primary sources scope the
CVEs to 6.9 and 7.0 and never mention the 6.8 branch; only secondary reporting
puts the injection at 6.8.0-6.8.5. A 6.8 site is still reported, at `medium`,
with the disagreement quoted in the finding, which is what the `unconfirmed`
label is for.

</details>

<details>
<summary><b><code>web/php2shell</code>: four ways a banner comparison fails</b></summary>

<br>

`PHP/8.4.27-dev` and `PHP/8.5.12RC1` are pre-releases that *precede* the release
they name; two headers can advertise two different versions; and following a
redirect can fingerprint a patched front end instead of the vulnerable origin.
So every version string from every probed response is collected and ranked
(`eol` > `affected` > `prerelease` > `no_patch_level` > `unparsed` >
`newer_branch` > `fixed`) and the most alarming decides. Redirects are not
followed by default.

</details>

<details>
<summary><b><code>web/react2shell</code>: the canary date is reported, never used</b></summary>

<br>

The Next.js version decides the verdict, per branch (15.0.5 / 15.1.9 / 15.2.6 /
15.3.6 / 15.4.8 / 15.5.7 / 16.0.7). The pinned React canary is evidence only:
the advisory is dated 2025-12-03, yet a patched 15.4.8 ships a canary built
2025-07-10, so a canary date cannot separate patched from unpatched.

</details>

<details>
<summary><b><code>web/nemesiis</code>: two separate axes</b></summary>

<br>

What decides *patched* is the System.Web build, read from a detailed error-page
footer (`ASP.NET Version:4.8.4465.0`), compared per servicing branch:

| branch | fixed at |
|---|---|
| 4.8.4xxx | 4.8.4813.0 |
| 4.8.9xxx | 4.8.9366.0 |
| 4.7.4xxx | 4.7.4152.0 |

What decides whether the traversal *reaches* the compile stage is the
application's `targetFramework`: legacy path handling is on only below 4.6.2,
so **`>= 4.6.2` is a mitigation, not an affected range**. A CLR 2.0 endpoint is
`not_vulnerable`: the flaw is in System.Web 4.x.

</details>

<details>
<summary><b><code>web/brotli2shell</code>: which direction matters</b></summary>

<br>

Not whether the server *supports* Brotli but whether it **decompresses** it.
Two one-byte POSTs settle it: `0x3b` is a valid empty Brotli stream
(decompresses to nothing), `0xff` is not a stream at all. Different answers mean
the body is being decompressed; identical answers mean `Content-Encoding` is not
acted on. Two requests, two bytes.

Whether decompression reaches the vulnerable path at the triggering size would
require uploading the crafted multi-megabyte stream, which is exploitation, so
it stays a `? to check`.

</details>

<details>
<summary><b><code>web/vbulletin2shell</code>: the floor matters as much as the ceiling</b></summary>

<br>

The fix ships only as a patch level on 6.2.2/6.2.3/6.2.4, and older releases
are affected with no patch path. The meta generator never shows the patch
level, so the 6.2.x set can only ever be a `potential`.

</details>

<details>
<summary><b><code>misc/java2shell</code>: agent mode</b></summary>

<br>

Nothing can be confirmed remotely. With `MODE=local` the checker works through
the preconditions in order and stops at the first that rules the host out:

1. JDK branch
2. the `avx512_vbmi` CPU flag
3. the JDK's gating flags, where **either one** closes the case:
   `UseAVX` below 3 (AVX-512 level) or `UseBASE64Intrinsics` off
4. those same two flags on every running JVM, read from `/proc/*/cmdline` and
   from `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`

Two independent HotSpot flags gate the vulnerable intrinsic, and a fleet is
often mitigated through one rather than the other: `-XX:UseAVX=2` keeps Base64
intrinsics but never selects the AVX-512 VBMI variant, while
`-XX:-UseBASE64Intrinsics` turns the intrinsic off altogether. The JDK default
only reflects the host CPU, so a service's command line is the one place a
mitigated fleet actually shows up.

A mixed fleet is reported as `3 of 7 running JVMs can reach the intrinsic`, with
each pid and which flag it carries. There is deliberately no upper version
bound: the fix shipped in the Oracle November 2026 CPU and the resulting build
numbers differ per distribution.

</details>

<details>
<summary><b><code>misc/text4shell</code>: logs mode</b></summary>

<br>

`MODE=logs` looks for `${script:`, `${dns:`, `${url:`, `${file:` and reports
file, line and content. It says **someone tried**, not that you are vulnerable
nor that the attempt succeeded.

</details>

<details>
<summary><b><code>misc/forti2shell</code>: client-side</b></summary>

<br>

It hits the client, not a listening service, and needs the user to visit a
malicious page. `MODE=remote` exits `skipped` explaining why. `ROOT=` lets you
inspect a disk mounted from an analysis host.

</details>

---

## Writing a checker

Copy the template and fill it in:

```bash
cp check2shell/checkers/misc/_template.py.example \
   check2shell/checkers/web/my_checker.py
```

You need a `BaseChecker` subclass with a `name`, a `description` and a `check()`
returning a `CheckResult`. The registry finds the module by walking the
`checkers` package: **there is no list to register in**.

```python
from ...core.checker import BaseChecker, Option
from ...core.http import get
from ...core.result import CheckResult, Severity
from ...core.versiondata import table


class MyChecker(BaseChecker):
    name = "web/my_checker"
    description = "One line on what it checks"
    severity = Severity.MEDIUM
    references = ["CVE-2024-00000"]
    authors = ["your.name"]
    options = [Option("PATH", "Path to check", default="/")]

    def check(self) -> CheckResult:
        fixed = table(self.name, "fixed")        # thresholds from data
        resp = get(self.get("TARGET") + self.get("PATH"),
                   timeout=self.get("TIMEOUT"))
        if "signature" in resp.body:
            return self.suspected(
                "affected version detected",
                evidence=[f"the body carries the signature (HTTP {resp.status})"],
                unverifiable=["whether the vulnerable code path is reachable",
                              *([c] if (c := fixed.caveat()) else [])],
            )
        return self.safe()
```

Checkers kept outside the repo (the team's private ones) load with
`-L /path/to/dir`.

### The contract

- [x] **Do not exploit**: observation only.
- [x] **Carry the evidence**: every positive verdict fills `evidence` with the
  reason. The report is for the customer, not just for you.
- [x] **Err toward the false positive.** `self.safe()` is only for conclusions
  that do not rest on the target's own claims: absence of the stack, an
  impossible code path, something you measured on the host, or something you
  observed directly.
- [x] **Keep version numbers out of the code.** Add them to `data/versions.json`
  with a `confidence` and a `source`, read them with `table(...)`, and fold
  `table.caveat()` into your open conditions so an unconfirmed threshold is
  visible in the report.
- [x] **Do not bring down the run**: exceptions are already caught by `run()` and
  become `Status.ERROR`.

### The four verdict helpers

| helper | status | use when |
|---|---|---|
| `vulnerable()` | `vulnerable` | you observed the defect itself, not a proxy for it |
| `suspected()` | `potential` | a version or configuration places the target in range |
| `unconfirmed_fix()` | `potential` (low) | the target claims to be patched, uncorroborated |
| `safe()` | `not_vulnerable` | ruled out independently of the target's claims |

Put observed facts in `evidence=[...]` and open conditions in `to_verify=[...]`
(which `suspected()` fills from its `unverifiable=` argument). The split is not
cosmetic: it is what lets a reader tell a measurement from an assumption, and it
is what the colours key off.

An open condition is a plain string, or an `OpenItem(text, command)` when a
safe, read-only command settles it; a `(text, command)` tuple works too.

```python
from ...core.result import OpenItem

unverifiable=[
    OpenItem("the installed build, which the banner may misreport",
             "php -i | grep -E '^(PHP Version|Server API)'"),
    "whether the vulnerable code path is reachable",   # no safe command exists
]
```

---

## Testing a checker

> [!TIP]
> A checker is only correct if you have watched it be wrong. Every defect found
> in this project so far surfaced by pointing a checker at a server that faked
> the condition, never by re-reading the code.

The pattern: a small `http.server` that reproduces the profile, one instance per
case, including the **negative** ones.

<details>
<summary><b><code>fake.py</code>: one fake server per profile</b></summary>

<br>

```python
# fake.py -- one server per profile, on its own port
import http.server, threading

PROFILES = {
    9001: {"X-Powered-By": "PHP/8.4.20"},   # affected
    9002: {"X-Powered-By": "PHP/8.4.27"},   # fixed  <- the case that matters
    9003: {"Server": "nginx/1.24"},          # not PHP at all
}

def make(port):
    headers = PROFILES[port]
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def do_GET(self):
            body = b"<html>hi</html>"
            self.send_response(200)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return http.server.ThreadingHTTPServer(("127.0.0.1", port), H)

for p in PROFILES:
    threading.Thread(target=make(p).serve_forever, daemon=True).start()
threading.Event().wait()
```

```bash
python3 fake.py &
for p in 9001 9002 9003; do
  printf "%s -> " $p
  ./c2s -t http://127.0.0.1:$p -c web/php2shell --no-color | grep -oE '\-> [a-z_]+'
done
```

</details>

Three habits worth keeping:

1. **Always include the fixed case.** A checker that reports everything as
   vulnerable passes a test suite of vulnerable targets.
2. **Route a run through a logging proxy** (`-x http://127.0.0.1:8080`) and read
   what was actually sent. That is how you prove the no-exploit rule holds
   rather than asserting it.
3. **Stub the unreachable parts.** CPU flags and installed JDKs cannot be faked
   on the host, so replace `_cpu_flags` and `_local_java_version` on an instance
   and exercise every branch.

---

## Project layout

```
check2shell/
├── c2s                        launcher: run without installing
├── pyproject.toml             packaging, entry points, package-data, licence
├── LICENSE                    MIT
├── README.md
└── check2shell/
    ├── cli.py                 argument parsing, batch mode, --show-versions
    ├── console.py             the interactive console and the banner
    ├── __main__.py            python3 -m check2shell
    ├── core/
    │   ├── checker.py         BaseChecker, Option, the verdict helpers
    │   ├── result.py          CheckResult, Status, Severity
    │   ├── registry.py        discovery of checkers, including external dirs
    │   ├── runner.py          thread pool, per-host semaphore, deadline
    │   ├── targets.py         CIDR / range / @file expansion
    │   ├── reach.py           the one-handshake reachability pre-check
    │   ├── http.py            stdlib HTTP client, proxy, redirect control
    │   ├── fingerprint.py     version parsing, meta tags, ALPN
    │   ├── versiondata.py     the version tables and their provenance
    │   └── report.py          colours, per-host table, JSON, --fail-on
    ├── data/
    │   └── versions.json      every version threshold, with sources
    └── checkers/
        ├── web/               HTTP-facing checks
        ├── network/           socket-level checks
        └── misc/              host-side (agent) checks + the template
```

---

## Licence

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Salvatore Bova.

In short: use it, change it, ship it, sell it, as long as the copyright notice
and the licence text travel with it. It comes with no warranty, which, for a
tool pointed at other people's infrastructure, is worth reading rather than
skipping.

The licence covers the code. It does not grant permission to test anything:
see the note at the top.
