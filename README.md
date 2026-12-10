# Network Reconnaissance & Port Scanner

A beginner-friendly Python project that uses **Nmap** to perform authorised TCP reconnaissance against a single private/lab IPv4 host. It identifies open TCP ports, makes light service/version guesses, and saves both JSON data and a readable text report.

> **Authorisation and safety:** Use this tool only on devices and networks you own or have explicit permission to assess. The program intentionally rejects public IP addresses, hostnames, and CIDR ranges. It scans one private, loopback, or link-local IPv4 address at a time. Do not use it to scan school, university, workplace, public, or third-party systems without written authorisation.

## Features

- Validates target scope before starting a scan.
- Uses Nmap TCP connect scanning (`-sT`) and light service detection (`-sV --version-light`).
- Limits each scan to 1,024 requested TCP ports.
- Parses Nmap XML output into structured data.
- Saves timestamped `.json`, `.txt`, and `.csv` reports.
- Exports open-port details into structured CSV files for easy analysis.
- Includes 10 automated unit tests covering target validation, port validation, XML parsing, and CSV report generation.
- Uses Python's standard library; no pip packages are required.

## Project structure

```text
network-reconnaissance-port-scanner/
├── README.md
├── LICENSE
├── .gitignore
├── requirements.txt
├── src/
│   ├── __init__.py
│   └── recon.py
├── tests/
│   ├── __init__.py
│   └── test_recon.py
├── examples/
│   └── sample-report.txt
└── reports/
    └── .gitkeep
```

## Requirements

- Python 3.10 or newer
- Nmap installed and available as the `nmap` command
- A private/lab target you own or are authorised to test

### Install Nmap

- **macOS (Homebrew):** `brew install nmap`
- **Ubuntu/Debian:** `sudo apt update && sudo apt install nmap`
- **Windows:** Install Nmap from the official Nmap website and ensure its install directory is on `PATH`.

Check the installation:

```bash
nmap --version
python3 --version
```

## Quick start

Clone the repository, then from its root directory run:

```bash
python3 src/recon.py 127.0.0.1
```

This scans the first 1,024 TCP ports on your own computer's loopback interface. It may report no open ports; that is a valid result.

Scan a specific set of ports on your own private lab machine:

```bash
python3 src/recon.py 192.168.1.20 --ports 22,80,443,8000-8010
```

Replace `192.168.1.20` with the actual private IPv4 address of a lab machine you own or have permission to test.

Choose a different output folder:

```bash
python3 src/recon.py 127.0.0.1 --ports 1-100 --output my-results
```

Set a host timeout (10–600 seconds):

```bash
python3 src/recon.py 127.0.0.1 --ports 1-100 --timeout 180
```

## Report formats

Each scan automatically generates three timestamped reports in the output directory:

| Format | Description |
|---|---|
| `.txt` | Human-readable scan report |
| `.json` | Structured scan data |
| `.csv` | Tabular open-port information for analysis |

### Example CSV output

```csv
target,timestamp_utc,port,protocol,state,service,product,version
127.0.0.1,2026-12-10T15:57:37+00:00,8000,tcp,open,http,SimpleHTTPServer,0.6

## Example output

The exact results depend on the services running on your lab machine. A sample report is provided in [`examples/sample-report.txt`](examples/sample-report.txt). Do not present sample results as if they came from your own scan.

Each real run creates three files under `reports/` (or your chosen output directory):

- `scan-TARGET-TIMESTAMP.txt` — human-readable report
- `scan-TARGET-TIMESTAMP.json` — structured results for later analysis
- `scan-TARGET-TIMESTAMP.csv` — tabular open-port details
## Run the tests

From the repository root:

```bash
python3 -m unittest discover -s tests -v
```

The tests do not run Nmap or scan a network. They test input validation and parsing logic only.

## How it works

1. The user supplies one target IPv4 address.
2. `ipaddress` checks that it is private, loopback, or link-local.
3. The requested ports are validated and capped at 1,024.
4. Python runs Nmap with a TCP connect scan and light service detection.
5. Nmap's XML output is parsed using `xml.etree.ElementTree`.
6. The tool saves the results as JSON, text, and CSV reports.
### Scan flags

| Flag | Meaning |
|---|---|
| `-sT` | TCP connect scan; completes the operating system's TCP connection process. |
| `-sV` | Attempts to identify the service and version on open ports. |
| `--version-light` | Uses a lighter set of service probes. |
| `-T3` | Uses Nmap's normal timing template. |
| `-p` | Selects the TCP ports to scan. |
| `-oX -` | Writes XML output to standard output so Python can parse it. |

## Understanding the results

- **Open:** A service accepted a connection on that port at scan time.
- **Closed:** The host responded, but no service was listening on that port.
- **Filtered:** A firewall or network control prevented Nmap from determining whether the port was open.
- **Service/version:** Nmap's best-effort identification; verify it before making security decisions.

An open port is not automatically a vulnerability. Determine whether the service is expected, necessary, correctly configured, and patched.

## Limitations

- IPv4 only; no hostnames, CIDR ranges, IPv6, UDP scans, or multi-host scans.
- The scope check is a guardrail, not a substitute for permission. Private IP space can still contain systems you do not own.
- Service/version detection is best-effort and may be incomplete or inaccurate.
- The tool does not exploit vulnerabilities, bypass firewalls, or attempt stealth.
- The report provides basic observations, not a formal penetration-test conclusion.

## Future improvements

- Add a comparison report between two authorised scans.
- Add optional UDP checks in a dedicated lab.
- Add a small dashboard for viewing historical results.
- Add richer report templates and severity ratings backed by verified findings.

## Learning outcomes

By completing this project, you practise Python functions, input validation, subprocess execution, XML parsing, JSON output, unit testing, TCP ports, service discovery, and responsible security reporting.

## Author

Fairy Bharwani

## License

MIT — see [`LICENSE`](LICENSE).

## Testing

The test suite contains 10 tests covering target validation, port validation, Nmap XML parsing, and CSV report generation, including empty scans. The tests do not run Nmap or scan a network.

GitHub Actions automatically runs the test suite when changes are pushed to the repository.
