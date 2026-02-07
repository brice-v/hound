package database

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type DB struct {
	conn *sql.DB
}

type HTTPRequest struct {
	ID            int64
	Timestamp     time.Time
	SrcHost       string
	SrcPort       uint16
	DstHost       string
	DstPort       uint16
	Method        string
	RequestURI    string
	QueryParams   string
	FormParams    string
	Body          string
	Headers       map[string][]string
	Host          string
	UserAgent     string
	ContentType   string
	ContentLength int64
}

type HTTPResponse struct {
	ID            int64
	Timestamp     time.Time
	SrcHost       string
	SrcPort       uint16
	DstHost       string
	DstPort       uint16
	StatusCode    int
	Status        string
	Body          string
	Headers       map[string][]string
	ContentType   string
	ContentLength int64
	RequestID     *int64 // Link to corresponding request if known
}

type CaptureSession struct {
	ID            int64
	StartTime     time.Time
	EndTime       *time.Time
	Interface     string
	FilterPort    int
	FilterHost    string
	TotalPackets  int64
	HTTPRequests  int64
	HTTPResponses int64
}

type HTTPPacket struct {
	ID           int64
	Timestamp    time.Time
	SrcHost      string
	SrcPort      uint16
	DstHost      string
	DstPort      uint16
	Method       string
	RequestURI   string
	QueryParams  string
	FormParams   string
	RequestBody  string
	ResponseType string
	ResponseBody string
}

type RawPacket struct {
	ID          int64
	Timestamp   time.Time
	SrcHost     string
	SrcPort     uint16
	DstHost     string
	DstPort     uint16
	Protocol    string
	PayloadSize int
	PayloadHex  string
	Info        string
	SessionID   int64
}

func New(dbPath string) (*DB, error) {
	conn, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	db := &DB{conn: conn}
	if err := db.createTables(); err != nil {
		return nil, fmt.Errorf("failed to create tables: %w", err)
	}

	return db, nil
}

func (d *DB) createTables() error {
	schema := `
	CREATE TABLE IF NOT EXISTS capture_sessions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		start_time DATETIME DEFAULT CURRENT_TIMESTAMP,
		end_time DATETIME,
		interface TEXT,
		filter_port INTEGER,
		filter_host TEXT,
		total_packets INTEGER DEFAULT 0,
		http_requests INTEGER DEFAULT 0,
		http_responses INTEGER DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS http_requests (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		src_host TEXT NOT NULL,
		src_port INTEGER NOT NULL,
		dst_host TEXT NOT NULL,
		dst_port INTEGER NOT NULL,
		method TEXT,
		request_uri TEXT,
		query_params TEXT,
		form_params TEXT,
		body TEXT,
		headers TEXT,  -- JSON encoded
		host TEXT,
		user_agent TEXT,
		content_type TEXT,
		content_length INTEGER,
		session_id INTEGER,
		FOREIGN KEY (session_id) REFERENCES capture_sessions(id)
	);

	CREATE TABLE IF NOT EXISTS http_responses (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		src_host TEXT NOT NULL,
		src_port INTEGER NOT NULL,
		dst_host TEXT NOT NULL,
		dst_port INTEGER NOT NULL,
		status_code INTEGER,
		status TEXT,
		body TEXT,
		headers TEXT,  -- JSON encoded
		content_type TEXT,
		content_length INTEGER,
		request_id INTEGER,
		session_id INTEGER,
		FOREIGN KEY (request_id) REFERENCES http_requests(id),
		FOREIGN KEY (session_id) REFERENCES capture_sessions(id)
	);

	CREATE TABLE IF NOT EXISTS http_packets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		src_host TEXT NOT NULL,
		src_port INTEGER NOT NULL,
		dst_host TEXT NOT NULL,
		dst_port INTEGER NOT NULL,
		method TEXT,
		request_uri TEXT,
		query_params TEXT,
		form_params TEXT,
		request_body TEXT,
		response_type TEXT,
		response_body TEXT
	);

	CREATE TABLE IF NOT EXISTS raw_packets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		src_host TEXT NOT NULL,
		src_port INTEGER NOT NULL,
		dst_host TEXT NOT NULL,
		dst_port INTEGER NOT NULL,
		protocol TEXT,
		payload_size INTEGER,
		payload_hex TEXT,
		info TEXT,
		session_id INTEGER,
		FOREIGN KEY (session_id) REFERENCES capture_sessions(id)
	);

	CREATE INDEX IF NOT EXISTS idx_raw_packets_timestamp ON raw_packets(timestamp);
	CREATE INDEX IF NOT EXISTS idx_raw_packets_session ON raw_packets(session_id);

	CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON http_requests(timestamp);
	CREATE INDEX IF NOT EXISTS idx_requests_src_host ON http_requests(src_host);
	CREATE INDEX IF NOT EXISTS idx_requests_dst_host ON http_requests(dst_host);
	CREATE INDEX IF NOT EXISTS idx_requests_method ON http_requests(method);
	CREATE INDEX IF NOT EXISTS idx_responses_timestamp ON http_responses(timestamp);
	CREATE INDEX IF NOT EXISTS idx_responses_status ON http_responses(status_code);
	CREATE INDEX IF NOT EXISTS idx_sessions_start ON capture_sessions(start_time);
	CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON http_packets(timestamp);
	CREATE INDEX IF NOT EXISTS idx_packets_src_host ON http_packets(src_host);
	CREATE INDEX IF NOT EXISTS idx_packets_dst_host ON http_packets(dst_host);
	`

	_, err := d.conn.Exec(schema)
	return err
}

func (d *DB) CreateSession(iface string, filterPort int, filterHost string) (int64, error) {
	query := `INSERT INTO capture_sessions (interface, filter_port, filter_host) VALUES (?, ?, ?)`
	result, err := d.conn.Exec(query, iface, filterPort, filterHost)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

func (d *DB) EndSession(sessionID int64, totalPackets, httpRequests, httpResponses int64) error {
	query := `UPDATE capture_sessions SET 
		end_time = CURRENT_TIMESTAMP, 
		total_packets = ?, 
		http_requests = ?, 
		http_responses = ? 
		WHERE id = ?`
	_, err := d.conn.Exec(query, totalPackets, httpRequests, httpResponses, sessionID)
	return err
}

func (d *DB) SaveHTTPRequest(req *HTTPRequest) (int64, error) {
	headersJSON, _ := json.Marshal(req.Headers)

	query := `
		INSERT INTO http_requests 
		(timestamp, src_host, src_port, dst_host, dst_port, method, request_uri, 
		 query_params, form_params, body, headers, host, user_agent, content_type, content_length)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	result, err := d.conn.Exec(query,
		req.Timestamp,
		req.SrcHost,
		req.SrcPort,
		req.DstHost,
		req.DstPort,
		req.Method,
		req.RequestURI,
		req.QueryParams,
		req.FormParams,
		req.Body,
		string(headersJSON),
		req.Host,
		req.UserAgent,
		req.ContentType,
		req.ContentLength,
	)

	if err != nil {
		return 0, err
	}

	return result.LastInsertId()
}

func (d *DB) SaveHTTPResponse(resp *HTTPResponse) (int64, error) {
	headersJSON, _ := json.Marshal(resp.Headers)

	query := `
		INSERT INTO http_responses 
		(timestamp, src_host, src_port, dst_host, dst_port, status_code, status, 
		 body, headers, content_type, content_length, request_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	result, err := d.conn.Exec(query,
		resp.Timestamp,
		resp.SrcHost,
		resp.SrcPort,
		resp.DstHost,
		resp.DstPort,
		resp.StatusCode,
		resp.Status,
		resp.Body,
		string(headersJSON),
		resp.ContentType,
		resp.ContentLength,
		resp.RequestID,
	)

	if err != nil {
		return 0, err
	}

	return result.LastInsertId()
}

func (d *DB) SaveHTTPPacket(packet *HTTPPacket) error {
	query := `
		INSERT INTO http_packets 
		(timestamp, src_host, src_port, dst_host, dst_port, method, request_uri, query_params, form_params, request_body, response_type, response_body)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	_, err := d.conn.Exec(query,
		packet.Timestamp,
		packet.SrcHost,
		packet.SrcPort,
		packet.DstHost,
		packet.DstPort,
		packet.Method,
		packet.RequestURI,
		packet.QueryParams,
		packet.FormParams,
		packet.RequestBody,
		packet.ResponseType,
		packet.ResponseBody,
	)

	return err
}

func (d *DB) SaveRawPacket(packet *RawPacket) (int64, error) {
	query := `
		INSERT INTO raw_packets 
		(timestamp, src_host, src_port, dst_host, dst_port, protocol, payload_size, payload_hex, info, session_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	result, err := d.conn.Exec(query,
		packet.Timestamp,
		packet.SrcHost,
		packet.SrcPort,
		packet.DstHost,
		packet.DstPort,
		packet.Protocol,
		packet.PayloadSize,
		packet.PayloadHex,
		packet.Info,
		packet.SessionID,
	)

	if err != nil {
		return 0, err
	}

	return result.LastInsertId()
}

func (d *DB) GetRawPackets(limit int) ([]*RawPacket, error) {
	query := `SELECT id, timestamp, src_host, src_port, dst_host, dst_port, protocol, 
			  payload_size, payload_hex, info, session_id 
			  FROM raw_packets ORDER BY timestamp DESC LIMIT ?`

	rows, err := d.conn.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var packets []*RawPacket
	for rows.Next() {
		p := &RawPacket{}
		err := rows.Scan(
			&p.ID, &p.Timestamp, &p.SrcHost, &p.SrcPort, &p.DstHost, &p.DstPort,
			&p.Protocol, &p.PayloadSize, &p.PayloadHex, &p.Info, &p.SessionID,
		)
		if err != nil {
			return nil, err
		}
		packets = append(packets, p)
	}

	return packets, rows.Err()
}

func (d *DB) GetPackets(limit int) ([]*HTTPPacket, error) {
	query := `SELECT id, timestamp, src_host, src_port, dst_host, dst_port, method, request_uri, 
			  query_params, form_params, request_body, response_type, response_body 
			  FROM http_packets ORDER BY timestamp DESC LIMIT ?`

	rows, err := d.conn.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var packets []*HTTPPacket
	for rows.Next() {
		p := &HTTPPacket{}
		err := rows.Scan(
			&p.ID, &p.Timestamp, &p.SrcHost, &p.SrcPort, &p.DstHost, &p.DstPort,
			&p.Method, &p.RequestURI, &p.QueryParams, &p.FormParams,
			&p.RequestBody, &p.ResponseType, &p.ResponseBody,
		)
		if err != nil {
			return nil, err
		}
		packets = append(packets, p)
	}

	return packets, rows.Err()
}

func (d *DB) GetRequests(limit int) ([]*HTTPRequest, error) {
	query := `SELECT id, timestamp, src_host, src_port, dst_host, dst_port, method, 
			  request_uri, query_params, form_params, body, headers, host, user_agent, 
			  content_type, content_length 
			  FROM http_requests ORDER BY timestamp DESC LIMIT ?`

	rows, err := d.conn.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var requests []*HTTPRequest
	for rows.Next() {
		r := &HTTPRequest{}
		var headersStr string
		err := rows.Scan(
			&r.ID, &r.Timestamp, &r.SrcHost, &r.SrcPort, &r.DstHost, &r.DstPort,
			&r.Method, &r.RequestURI, &r.QueryParams, &r.FormParams, &r.Body,
			&headersStr, &r.Host, &r.UserAgent, &r.ContentType, &r.ContentLength,
		)
		if err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(headersStr), &r.Headers)
		requests = append(requests, r)
	}

	return requests, rows.Err()
}

func (d *DB) GetResponses(limit int) ([]*HTTPResponse, error) {
	query := `SELECT id, timestamp, src_host, src_port, dst_host, dst_port, status_code, 
			  status, body, headers, content_type, content_length, request_id 
			  FROM http_responses ORDER BY timestamp DESC LIMIT ?`

	rows, err := d.conn.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var responses []*HTTPResponse
	for rows.Next() {
		r := &HTTPResponse{}
		var headersStr string
		err := rows.Scan(
			&r.ID, &r.Timestamp, &r.SrcHost, &r.SrcPort, &r.DstHost, &r.DstPort,
			&r.StatusCode, &r.Status, &r.Body, &headersStr, &r.ContentType,
			&r.ContentLength, &r.RequestID,
		)
		if err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(headersStr), &r.Headers)
		responses = append(responses, r)
	}

	return responses, rows.Err()
}

func (d *DB) GetStats() (totalPackets, httpRequests, httpResponses int64, err error) {
	err = d.conn.QueryRow("SELECT COUNT(*) FROM http_packets").Scan(&totalPackets)
	if err != nil {
		return 0, 0, 0, err
	}

	err = d.conn.QueryRow("SELECT COUNT(*) FROM http_requests").Scan(&httpRequests)
	if err != nil {
		return 0, 0, 0, err
	}

	err = d.conn.QueryRow("SELECT COUNT(*) FROM http_responses").Scan(&httpResponses)
	if err != nil {
		return 0, 0, 0, err
	}

	return
}

func (d *DB) Close() error {
	return d.conn.Close()
}
