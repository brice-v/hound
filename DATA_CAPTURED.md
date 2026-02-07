# Hound - HTTP Traffic Capture Summary

## Overview
Hound captures complete HTTP request and response data from network traffic and stores it in SQLite database.

## Database Schema

### 1. HTTP Requests Table (`http_requests`)
Captures all incoming HTTP requests with the following fields:

| Field | Type | Description |
|-------|------|-------------|
| `id` | INTEGER | Primary key, auto-increment |
| `timestamp` | DATETIME | When the request was captured |
| `src_host` | TEXT | Source IP address |
| `src_port` | INTEGER | Source port number |
| `dst_host` | TEXT | Destination IP address |
| `dst_port` | INTEGER | Destination port number |
| `method` | TEXT | HTTP method (GET, POST, PUT, DELETE, etc.) |
| `request_uri` | TEXT | Request path (e.g., /api/users) |
| `query_params` | TEXT | URL query parameters (e.g., page=1&limit=10) |
| `form_params` | TEXT | Form parameters from POST/PUT/PATCH requests |
| `body` | TEXT | Request body content |
| `headers` | TEXT | **JSON-encoded** all HTTP headers |
| `host` | TEXT | Host header value |
| `user_agent` | TEXT | User-Agent header value |
| `content_type` | TEXT | Content-Type header |
| `content_length` | INTEGER | Content-Length header value |
| `session_id` | INTEGER | Reference to capture session |

### 2. HTTP Responses Table (`http_responses`)
Captures all outgoing HTTP responses with the following fields:

| Field | Type | Description |
|-------|------|-------------|
| `id` | INTEGER | Primary key, auto-increment |
| `timestamp` | DATETIME | When the response was captured |
| `src_host` | TEXT | Source IP address (server) |
| `src_port` | INTEGER | Source port number |
| `dst_host` | TEXT | Destination IP address (client) |
| `dst_port` | INTEGER | Destination port number |
| `status_code` | INTEGER | HTTP status code (200, 404, 500, etc.) |
| `status` | TEXT | Full status line (e.g., "200 OK") |
| `body` | TEXT | Response body content |
| `headers` | TEXT | **JSON-encoded** all HTTP headers |
| `content_type` | TEXT | Content-Type header |
| `content_length` | INTEGER | Content-Length header value |
| `request_id` | INTEGER | Reference to corresponding request (if matched) |
| `session_id` | INTEGER | Reference to capture session |

### 3. HTTP Packets Table (`http_packets`)
Legacy combined table for backward compatibility:

| Field | Type | Description |
|-------|------|-------------|
| `id` | INTEGER | Primary key, auto-increment |
| `timestamp` | DATETIME | When packet was captured |
| `src_host` | TEXT | Source IP address |
| `src_port` | INTEGER | Source port |
| `dst_host` | TEXT | Destination IP address |
| `dst_port` | INTEGER | Destination port |
| `method` | TEXT | HTTP method (for requests) |
| `request_uri` | TEXT | Request URI (for requests) |
| `query_params` | TEXT | Query parameters (for requests) |
| `form_params` | TEXT | Form parameters (for requests) |
| `request_body` | TEXT | Request body (for requests) |
| `response_type` | TEXT | Content-Type (for responses) |
| `response_body` | TEXT | Response body (for responses) |

### 4. Capture Sessions Table (`capture_sessions`)
Tracks capture session metadata:

| Field | Type | Description |
|-------|------|-------------|
| `id` | INTEGER | Primary key, auto-increment |
| `start_time` | DATETIME | When capture started |
| `end_time` | DATETIME | When capture ended |
| `interface` | TEXT | Network interface used |
| `filter_port` | INTEGER | Port filter applied (0 = all) |
| `filter_host` | TEXT | Host filter applied |
| `total_packets` | INTEGER | Total packets processed |
| `http_requests` | INTEGER | Number of HTTP requests captured |
| `http_responses` | INTEGER | Number of HTTP responses captured |

## What Gets Captured

### HTTP Requests Capture:
- **Method**: GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH
- **URI**: Full request path (/api/users, /index.html, etc.)
- **Ports**: Both source and destination ports
- **Headers**: All HTTP headers (User-Agent, Accept, Content-Type, etc.)
- **Query Parameters**: URL parameters (?page=1&limit=10)
- **Form Parameters**: POST/PUT body form data
- **Body**: Complete request body (respects max-body-size limit)
- **Host**: Host header
- **User Agent**: User-Agent string
- **Content Info**: Content-Type and Content-Length

### HTTP Responses Capture:
- **Status Code**: 200, 404, 500, etc.
- **Status Text**: Full status ("200 OK", "404 Not Found")
- **Ports**: Both source and destination ports
- **Headers**: All HTTP response headers
- **Body**: Complete response body (supports gzip decompression)
- **Content Info**: Content-Type and Content-Length
- **Request Link**: Links to corresponding request (when matched)

## Query Examples

### View all captured requests:
```sql
SELECT timestamp, method, request_uri, src_host, dst_host 
FROM http_requests 
ORDER BY timestamp DESC;
```

### View all captured responses with status codes:
```sql
SELECT timestamp, status_code, status, src_host, dst_host 
FROM http_responses 
ORDER BY timestamp DESC;
```

### View requests with their bodies:
```sql
SELECT timestamp, method, request_uri, body 
FROM http_requests 
WHERE body IS NOT NULL AND body != ''
ORDER BY timestamp DESC;
```

### View responses with specific status code:
```sql
SELECT * FROM http_responses 
WHERE status_code = 404 
ORDER BY timestamp DESC;
```

### View capture session statistics:
```sql
SELECT * FROM capture_sessions ORDER BY start_time DESC;
```

### View headers for a specific request:
```sql
SELECT headers FROM http_requests WHERE id = 1;
-- Parse the JSON to see all headers
```

## Configuration Options

Control what gets captured with these flags:

```bash
# Capture request bodies (default: true)
--capture-body=true

# Capture response bodies (default: true)  
--capture-response=true

# Maximum body size (default: 1MB)
--max-body=1048576

# Listen duration (default: 5s)
--duration=10s

# Filter by port
--port=8080

# Filter by host
--host=192.168.1.100

# Inspect all ports and filter HTTP traffic intelligently (default: true)
--all-ports=true
```

## Data Storage Notes

1. **Headers are JSON-encoded** in the database for efficient storage of multiple values
2. **Bodies respect size limits** - large bodies are truncated to max-body-size
3. **Gzip responses are automatically decompressed** before storage
4. **All timestamps are in local timezone**
5. **Form params only captured for POST, PUT, PATCH methods**
6. **Both request and response are stored** for complete HTTP conversation tracking
7. **Legacy http_packets table maintained** for backward compatibility

## Complete Data Flow

1. Packet captured from network interface
2. Filtered by port/host if filters specified
3. HTTP detection (checks if it looks like HTTP traffic)
4. Parsed as HTTP request or response
5. All fields extracted (headers, body, params, etc.)
6. Saved to appropriate table(s):
   - `http_requests` for requests
   - `http_responses` for responses  
   - `http_packets` for backward compatibility
7. Statistics updated in `capture_sessions`
8. Real-time stats displayed (if verbose mode)