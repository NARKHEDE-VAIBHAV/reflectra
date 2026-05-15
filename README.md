# Reflectra

> High performance XSS scanning framework built for scalable real world testing with browser verified detection.

Reflectra combines a concurrent Go based scanning engine with Playwright powered browser validation to detect real executable XSS instead of simple reflections.

The framework is designed for:

* high speed reconnaissance
* large scale scanning
* real browser verification
* lower false positives
* stored and reflected XSS workflows

---

# Features

* Concurrent Go based crawler and scanner
* Real browser confirmation using Playwright
* Reflection analysis engine
* GET and POST parameter testing
* Dynamic crawling support
* Stored XSS workflow support
* WAF aware payload mutation
* Smart URL deduplication
* Automatic parameter discovery
* Blind XSS callback support
* JavaScript endpoint extraction
* DOM interaction engine
* Context detection system
* Cookie/session support
* Large scale scanning architecture
* Real trigger validation
* JSON export support
* Multi phase scanning pipeline

---

# Architecture

## xss.go

Handles:

* crawling
* reflection analysis
* parameter discovery
* concurrent scanning
* payload orchestration
* WAF handling
* stored/reflected workflows

## ptconfirm.py

Automatically executed and managed internally by the Go scanning engine.

Handles:

* Playwright execution
* browser validation
* event triggering
* DOM interaction testing
* GET/POST confirmation
* dialog detection

---

# Installation

## Install Go

```bash
https://go.dev/dl/
```

## Install Python Dependencies

```bash
pip install playwright requests beautifulsoup4
```

## Install Playwright Browser

```bash
playwright install chromium
```

## Clone Repository

```bash
git clone https://github.com/NARKHEDE-VAIBHAV/reflectra.git

cd reflectra
```

---

# Build

```bash
go build -ldflags="-s -w" -o reflectra xss.go
```

---

# Basic Usage

## Basic Scan

```bash
./reflectra -u https://target.com
```

Explanation:

* `-u` specifies the target URL.
* Reflectra automatically crawls the target and searches for XSS injection points.

---

## Deep Crawl Scan

```bash
./reflectra -u https://target.com -d 5
```

Explanation:

* `-d` controls crawler depth.
* Higher depth scans more pages but increases scan time.

---

## Multi Threaded Scan

```bash
./reflectra -u https://target.com -t 100
```

Explanation:

* `-t` controls concurrent worker threads.
* Higher thread count improves speed but increases resource usage.

---

## Dynamic JavaScript Crawling

```bash
./reflectra -u https://target.com -dynamic
```

Explanation:

* Enables Playwright powered crawling.
* Useful for SPAs and JavaScript heavy applications.

---

## Authenticated Scan

```bash
./reflectra -u https://target.com -cookies "session=abc123"
```

Explanation:

* Injects cookies into every request.
* Useful for authenticated panels and user specific pages.

---

## Reflection Only Scan

```bash
./reflectra -u https://target.com -skip-xss
```

Explanation:

* Stops after reflection analysis.
* Does not execute payload verification.

---

## Visible Browser Verification

```bash
./reflectra -u https://target.com -headed
```

Explanation:

* Launches visible Chromium browser during validation.

---

## Save JSON Output

```bash
./reflectra -u https://target.com -json-out results.json
```

Explanation:

* Saves scan results into JSON format.

---

# Example Usage

## Balanced Scan

```bash
go run xss.go -u https://target.com -d 3 -t 10 -c 10
```

### Explanation

| Flag | Description |
|---|---|
| `-u` | Target URL |
| `-d 3` | Crawl up to 3 levels deep |
| `-t 10` | Use 10 concurrent crawler threads |
| `-c 10` | Use 10 browser contexts for Playwright verification |

This setup provides a balanced scan with moderate concurrency and browser validation performance.

---

## High Speed Scan

```bash
./reflectra -u https://target.com -d 5 -t 100 -c 20
```

This configuration is optimized for larger targets and faster crawling.

- Increase `-t` for faster crawling
- Increase `-c` for faster browser verification

---

# Recommended Tuning

| Target Size | Threads (`-t`) | Browser Contexts (`-c`) |
|---|---|---|
| Small | 10 | 5 |
| Medium | 50 | 10 |
| Large | 100+ | 20+ |

---

# Performance Tips

- Higher `-t` values improve crawling speed
- Higher `-c` values improve browser verification throughput
- Extremely high values may increase RAM and CPU usage
- Dynamic crawling performs better on JavaScript heavy applications
- Lower depth scans are faster but may miss deeper attack surfaces

---

# Flags

# Core Scanning Flags

| Flag                  | Description                                |
| --------------------- | ------------------------------------------ |
| `-u`                  | Target URL to crawl and scan               |
| `-d`                  | Maximum crawl depth                        |
| `-t`                  | Number of crawler threads                  |
| `-stored-workers`     | Workers for stored XSS page checking       |
| `-timeout`            | HTTP timeout in seconds                    |
| `-host-only`          | Restrict crawling to the exact host        |
| `-dynamic`            | Enable Playwright powered dynamic crawling |
| `-dynamic-timeout-ms` | Playwright navigation timeout              |
| `-dynamic-settle-ms`  | Extra settle wait after navigation         |
| `-skip-special-char`  | Skip special character classification      |
| `-no-color`           | Disable ANSI colors                        |
| `-json`               | Print Phase 2 JSON output to stdout        |
| `-json-out`           | Save Phase 2 JSON results to file          |
| `-v`                  | Verbose mode                               |
| `-skip-xss`           | Stop after reflection analysis phase       |

---

# XSS Payload Scanning Flags

| Flag                      | Description                                      |
| ------------------------- | ------------------------------------------------ |
| `-p`                      | Custom payload file                              |
| `-strict`                 | Strict payload file                              |
| `-strick`                 | Alias for `-strict`                              |
| `-o`                      | Output JSON file                                 |
| `-strict-max-payloads`    | Maximum strict payloads per entry                |
| `-max-payloads`           | Maximum normal payloads per entry                |
| `-browser-timeout`        | Browser verification timeout                     |
| `-headed`                 | Run browser visibly                              |
| `-c`                      | Number of browser contexts                       |
| `-tabs`                   | Pages per browser context                        |
| `-browser-score-gate`     | Minimum score required before browser validation |
| `-skip-batch-python`      | Skip Python validation for batch hits            |
| `-single-python-fallback` | Enable Python fallback confirmation              |

---

# Authentication Flags

| Flag       | Description                       |
| ---------- | --------------------------------- |
| `-cookies` | Inject cookies into every request |

---

# Scanning Workflow

## Phase 1 : Crawling & Discovery

Reflectra begins by crawling the target application using a high concurrency Go based engine.

During this phase the scanner:

* discovers internal links
* extracts GET and POST parameters
* parses forms and inputs
* collects JavaScript endpoints
* identifies potential injection points
* performs dynamic browser crawling when enabled
* builds a deduplicated scan queue

If `-dynamic` is enabled, Playwright powered crawling is used to discover routes and endpoints generated by JavaScript heavy applications and SPAs.

This phase focuses on maximizing target surface coverage while keeping memory usage and duplicate requests low.

---

## Phase 2 : Reflection Analysis & Payload Injection

After discovery, Reflectra analyzes every collected endpoint for reflection behavior.

During this phase the scanner:

* injects probe payloads into parameters
* detects reflected input locations
* identifies execution contexts
* classifies HTML, attribute, script, and DOM reflections
* performs special character analysis
* applies payload mutation techniques
* tests WAF behavior and filtering logic
* prioritizes high confidence injection points

The scanner attempts to determine whether user controlled input can break out of its current context and become executable JavaScript.

This phase reduces unnecessary browser verification requests by filtering weak reflections early.

---

## Phase 3 : Automatic Browser Verification

Potentially exploitable findings are automatically passed into the Playwright verification engine powered by `ptconfirm.py`.

During this phase Reflectra:

* launches isolated browser contexts
* injects generated payloads
* executes real Chromium based rendering
* triggers DOM interactions automatically
* simulates keyboard and mouse events
* handles GET and POST based payloads
* verifies actual JavaScript execution
* detects alert/confirm/prompt dialogs
* performs event based trigger testing
* validates browser level exploitation

Unlike simple reflection scanners, Reflectra confirms whether payloads actually execute inside a real browser environment.

This significantly reduces false positives.

---

## Phase 4 : Real Trigger Validation & Reporting

Once execution is confirmed, Reflectra validates and records the finding.

During this phase the scanner:

* stores confirmed payloads
* saves trigger URLs and request data
* exports JSON results
* records execution context
* tracks reflected parameters
* logs browser verification details
* categorizes findings by confidence
* generates final scan output

Only findings that successfully execute inside the browser are treated as confirmed XSS results.

---

# Performance Notes

Reflectra separates scanning and browser validation into different stages to improve scalability and reduce unnecessary browser overhead.

The framework focuses on:

* lower false positives
* real executable XSS
* scalable architecture
* high concurrency scanning
* real browser confirmation

---

# Contributing

Reflectra is open to contributions.

Contributions are welcome for:

* payload improvements
* DOM XSS analysis
* browser optimization
* parameter discovery
* performance tuning
* JavaScript sink analysis
* new detection techniques
* documentation improvements

All constructive contributions are welcome.

---

# Current Goals

* smarter payload generation
* advanced DOM XSS analysis
* browser reuse pools
* JavaScript sink tracking
* payload ranking engine
* SPA framework support

---

# Disclaimer

This project is intended for authorized security testing and educational purposes only.

Use only on systems you own or have permission to test.

The author is not responsible for misuse.
