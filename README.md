# Hound

A Go-based HTTP packet sniffer that captures and stores HTTP traffic in a SQLite database.

## Features

- **Packet Capture**: Uses gopacket library to read packets directly from network interfaces
- **Smart HTTP Detection**: Automatically inspects all ports but only captures HTTP-looking traffic
- **HTTP Traffic Analysis**: Captures HTTP requests and responses including:
  - Request URI, Query Parameters, Form Parameters
  - Request Method and Body
  - Response Type and Body
  - Source/Destination Host and Port
- **SQLite Storage**: Stores all captured data in SQLite database with separate tables for requests, responses, and sessions
- **Configurable Filtering**: Filter by port, host, source, destination
- **Auto Interface Detection**: Automatically detects active network interface
- **Time-based Capture**: Default 5-second capture window (configurable)
- **Live Statistics**: Real-time packet count display
- **Graceful Shutdown**: Clean exit on Ctrl+C with capture summary
- **Better Error Handling**: Clear error messages, especially for permission issues
- **Logging**: Log to stderr or file
- **Beautiful CLI**: Enhanced CLI with colors and better UX

## Usage

```bash
# Build
go build -o hound .

# Run with defaults (listens for 5 seconds on all ports, captures HTTP traffic)
sudo ./hound

# Listen for 10 seconds
sudo ./hound --duration 10s

# Specify interface
sudo ./hound --interface eth0

# Filter by specific port
sudo ./hound --port 8080

# Filter by host
sudo ./hound --host 192.168.1.100

# Filter by source host
sudo ./hound --src 192.168.1.100

# Filter by destination host
sudo ./hound --dst 10.0.0.1

# Custom database path
sudo ./hound --db /path/to/packets.db

# Disable request body capture
sudo ./hound --capture-body=false

# Disable response body capture
sudo ./hound --capture-response=false

# Set maximum body size (bytes)
sudo ./hound --max-body 2097152

# Enable verbose output
sudo ./hound --verbose

# Log to file
sudo ./hound --log /var/log/hound.log
```

## CLI Commands

```bash
# Show help
hound --help

# Examples with short flags
sudo hound -t 30s -p 3000 -d myapp.db
```

## Flags

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--interface` | `-i` | Network interface to sniff (auto-detected) | - |
| `--db` | `-d` | SQLite database path | `packets.db` |
| `--port` | `-p` | Filter by destination port (0 for all) | `0` (all ports) |
| `--host` | - | Filter by host/IP address | - |
| `--src` | - | Filter by source host/IP address | - |
| `--dst` | - | Filter by destination host/IP address | - |
| `--capture-body` | - | Capture HTTP request bodies | `true` |
| `--capture-response` | - | Capture HTTP response bodies | `true` |
| `--max-body` | - | Maximum body size in bytes | `1048576` (1MB) |
| `--duration` | `-t` | Duration to listen for packets | `5s` |
| `--log` | `-l` | Log file path (default: stderr) | - |
| `--verbose` | `-v` | Enable verbose output | `false` |
| `--all-ports` | - | Inspect all ports and filter HTTP traffic | `true` |

## Database Schema

Hound stores data in multiple SQLite tables for optimal organization:

### http_requests
Captures complete HTTP request information:
- **Basic Info**: timestamp, src_host, src_port, dst_host, dst_port
- **Request Details**: method, request_uri, query_params, form_params, body
- **Headers**: All HTTP headers (JSON-encoded), Host, User-Agent
- **Content**: Content-Type, Content-Length

### http_responses
Captures complete HTTP response information:
- **Basic Info**: timestamp, src_host, src_port, dst_host, dst_port
- **Status**: status_code, status (e.g., "200 OK")
- **Body**: Full response body (gzip auto-decompressed)
- **Headers**: All HTTP headers (JSON-encoded)
- **Content**: Content-Type, Content-Length

### http_packets (Legacy)
Combined table for backward compatibility with the original schema.

### capture_sessions
Tracks capture session metadata and statistics.

**See [DATA_CAPTURED.md](DATA_CAPTURED.md) for complete documentation.**

## Testing

```bash
# Run all tests
go test ./... -v

# Run with coverage
go test ./... -cover
```

## Requirements

- Go 1.21+
- libpcap-dev (for packet capture)
- **Root/admin privileges** (to capture packets)

## Installation of Dependencies

### Ubuntu/Debian
```bash
sudo apt-get install libpcap-dev
```

### macOS
```bash
brew install libpcap
```

## Example Output

```
╔════════════════════════════════════════════════╗
║              Hound HTTP Sniffer                ║
╚════════════════════════════════════════════════╝

Interface:     eth0
Database:      packets.db
Duration:      5s

Listening for 5s... (Press Ctrl+C to stop early)

Packets: 1523 | HTTP Requests: 45 | HTTP Responses: 45

Duration reached. Shutting down...

═══════════════════════════════════════════════════
                    Capture Stats                  
═══════════════════════════════════════════════════
Total Packets Processed: 1523
HTTP Requests Captured:  45
HTTP Responses Captured: 45
Data saved to:           packets.db
═══════════════════════════════════════════════════

✓ Capture complete
```

## Permissions

Hound requires root/admin privileges to capture network packets. If you run without sudo, you'll see:

```
Error: Hound requires root privileges to capture packets.
Please run with sudo:
  sudo hound
```

## License

MIT