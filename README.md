# Virtual Stateful Inspection Firewall

A Python-based stateful inspection firewall simulator built with Scapy, openpyxl, and ReportLab. Implements a full TCP finite state machine, 5-tuple connection tracking, and rule-based packet filtering across configurable batch sizes.

## What It Does

- Tracks TCP connections through the full 3-way handshake (SYN → SYN-ACK → ESTABLISHED → FIN → CLOSED)
- Maintains a 5-tuple state table: `(src_ip, dst_ip, src_port, dst_port, protocol)`
- Classifies traffic as inbound or outbound based on subnet (`192.168.x.x` = internal)
- Enforces rule sets: drops port scans, rejects ACK scans with RST, blocks UDP floods
- Times out idle connections after 300 seconds
- Runs across batch sizes of 50, 100, 200, 300, and 500 packets with per-batch isolation
- Outputs a color-coded Excel report with charts and a detailed PDF analysis

## Results (5 Batches, 1,150 Total Packets)

| Batch | Packets | Allowed | Dropped | Rejected | Active States |
|-------|---------|---------|---------|----------|---------------|
| 50    | 50      | 44      | 4       | 2        | 9             |
| 100   | 100     | 88      | 8       | 4        | 17            |
| 200   | 200     | 177     | 15      | 8        | 35            |
| 300   | 300     | 265     | 23      | 12       | 52            |
| 500   | 500     | 441     | 38      | 21       | 71            |

~10% block rate across all batches. Attack types detected: inbound SYN port scans, bare ACK scans, unsolicited UDP floods.

## Tech Stack

- **Python 3.x**
- **Scapy** — packet structure and PCAP parsing
- **openpyxl** — Excel report generation with stacked bar and line charts
- **ReportLab** — PDF generation

## Setup

```bash
pip install scapy openpyxl reportlab
python stateful_firewall.py        # run firewall across all batches
python build_outputs.py            # generate Excel + updated PDF
python generate_pdfs.py            # generate setup + explanation PDFs
```

See `outputs/setup_instructions.pdf` for full installation and usage guide.

## Run Modes

| Mode | Command |
|------|---------|
| Simulated traffic (all batches) | `python stateful_firewall.py` |
| From CSV file | Pass CSV path in `run_from_csv()` |
| From PCAP capture | Pass PCAP path in `run_from_pcap()` (requires Scapy) |

## Project Structure

```
stateful_firewall.py   # StateTable + StatefulFirewall classes, packet generator
build_outputs.py       # Excel + PDF report builder
generate_pdfs.py       # Setup instructions + technical explanation PDFs
outputs/               # Pre-generated reports
```
