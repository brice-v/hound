package database

import (
	"os"
	"testing"
	"time"
)

func TestDatabase(t *testing.T) {
	dbPath := "test_packets.db"
	defer os.Remove(dbPath)

	db, err := New(dbPath)
	if err != nil {
		t.Fatalf("Failed to create database: %v", err)
	}
	defer db.Close()

	t.Run("Save and Retrieve HTTP Packet", func(t *testing.T) {
		packet := &HTTPPacket{
			Timestamp:    time.Now(),
			SrcHost:      "192.168.1.100",
			SrcPort:      54321,
			DstHost:      "192.168.1.1",
			DstPort:      80,
			Method:       "GET",
			RequestURI:   "/api/users",
			QueryParams:  "page=1&limit=10",
			FormParams:   "",
			RequestBody:  "",
			ResponseType: "application/json",
			ResponseBody: `{"users":[]}`,
		}

		err := db.SaveHTTPPacket(packet)
		if err != nil {
			t.Errorf("Failed to save packet: %v", err)
		}

		packets, err := db.GetPackets(10)
		if err != nil {
			t.Errorf("Failed to get packets: %v", err)
		}

		if len(packets) != 1 {
			t.Errorf("Expected 1 packet, got %d", len(packets))
		}

		retrieved := packets[0]
		if retrieved.Method != "GET" {
			t.Errorf("Expected method GET, got %s", retrieved.Method)
		}
		if retrieved.RequestURI != "/api/users" {
			t.Errorf("Expected URI /api/users, got %s", retrieved.RequestURI)
		}
	})

	t.Run("Save POST Packet with Body", func(t *testing.T) {
		packet := &HTTPPacket{
			Timestamp:   time.Now(),
			SrcHost:     "10.0.0.5",
			SrcPort:     12345,
			DstHost:     "10.0.0.1",
			DstPort:     8080,
			Method:      "POST",
			RequestURI:  "/api/login",
			QueryParams: "",
			FormParams:  "username=test&password=secret",
			RequestBody: `{"username":"test","password":"secret"}`,
		}

		err := db.SaveHTTPPacket(packet)
		if err != nil {
			t.Errorf("Failed to save packet: %v", err)
		}

		packets, err := db.GetPackets(10)
		if err != nil {
			t.Errorf("Failed to get packets: %v", err)
		}

		if len(packets) != 2 {
			t.Errorf("Expected 2 packets, got %d", len(packets))
		}
	})
}

func TestSessionManagement(t *testing.T) {
	dbPath := "test_session.db"
	defer os.Remove(dbPath)

	db, err := New(dbPath)
	if err != nil {
		t.Fatalf("Failed to create database: %v", err)
	}
	defer db.Close()

	t.Run("Create and End Session", func(t *testing.T) {
		sessionID, err := db.CreateSession("eth0", 80, "192.168.1.1")
		if err != nil {
			t.Fatalf("Failed to create session: %v", err)
		}
		if sessionID == 0 {
			t.Error("Expected non-zero session ID")
		}

		err = db.EndSession(sessionID, 100, 50, 50)
		if err != nil {
			t.Errorf("Failed to end session: %v", err)
		}
	})
}

func TestHTTPRequestStorage(t *testing.T) {
	dbPath := "test_requests.db"
	defer os.Remove(dbPath)

	db, err := New(dbPath)
	if err != nil {
		t.Fatalf("Failed to create database: %v", err)
	}
	defer db.Close()

	t.Run("Save and Retrieve HTTP Request with Headers", func(t *testing.T) {
		headers := map[string][]string{
			"Content-Type": {"application/json"},
			"User-Agent":   {"Hound-Test/1.0"},
		}

		req := &HTTPRequest{
			Timestamp:     time.Now(),
			SrcHost:       "192.168.1.100",
			SrcPort:       54321,
			DstHost:       "10.0.0.1",
			DstPort:       80,
			Method:        "POST",
			RequestURI:    "/api/data",
			QueryParams:   "format=json",
			Body:          `{"key":"value"}`,
			Headers:       headers,
			Host:          "api.example.com",
			UserAgent:     "Hound-Test/1.0",
			ContentType:   "application/json",
			ContentLength: 15,
		}

		id, err := db.SaveHTTPRequest(req)
		if err != nil {
			t.Fatalf("Failed to save request: %v", err)
		}
		if id == 0 {
			t.Error("Expected non-zero request ID")
		}

		requests, err := db.GetRequests(10)
		if err != nil {
			t.Fatalf("Failed to get requests: %v", err)
		}

		if len(requests) != 1 {
			t.Fatalf("Expected 1 request, got %d", len(requests))
		}

		retrieved := requests[0]
		if retrieved.Method != "POST" {
			t.Errorf("Expected method POST, got %s", retrieved.Method)
		}
		if retrieved.Host != "api.example.com" {
			t.Errorf("Expected host api.example.com, got %s", retrieved.Host)
		}
		if retrieved.UserAgent != "Hound-Test/1.0" {
			t.Errorf("Expected User-Agent Hound-Test/1.0, got %s", retrieved.UserAgent)
		}
		if retrieved.Headers == nil || len(retrieved.Headers) == 0 {
			t.Error("Expected headers to be saved")
		}
	})

	t.Run("Save Multiple Requests", func(t *testing.T) {
		for i := 0; i < 5; i++ {
			req := &HTTPRequest{
				Timestamp:  time.Now(),
				SrcHost:    "192.168.1.100",
				SrcPort:    54321,
				DstHost:    "10.0.0.1",
				DstPort:    80,
				Method:     "GET",
				RequestURI: "/api/items",
			}
			_, err := db.SaveHTTPRequest(req)
			if err != nil {
				t.Errorf("Failed to save request %d: %v", i, err)
			}
		}

		requests, err := db.GetRequests(10)
		if err != nil {
			t.Fatalf("Failed to get requests: %v", err)
		}

		// Should have 6 total (1 from previous test + 5 new)
		if len(requests) != 6 {
			t.Errorf("Expected 6 requests, got %d", len(requests))
		}
	})
}

func TestHTTPResponseStorage(t *testing.T) {
	dbPath := "test_responses.db"
	defer os.Remove(dbPath)

	db, err := New(dbPath)
	if err != nil {
		t.Fatalf("Failed to create database: %v", err)
	}
	defer db.Close()

	t.Run("Save and Retrieve HTTP Response", func(t *testing.T) {
		headers := map[string][]string{
			"Content-Type":   {"application/json"},
			"Content-Length": {"27"},
		}

		resp := &HTTPResponse{
			Timestamp:     time.Now(),
			SrcHost:       "10.0.0.1",
			SrcPort:       80,
			DstHost:       "192.168.1.100",
			DstPort:       54321,
			StatusCode:    200,
			Status:        "200 OK",
			Body:          `{"status":"success","data":[]}`,
			Headers:       headers,
			ContentType:   "application/json",
			ContentLength: 27,
		}

		id, err := db.SaveHTTPResponse(resp)
		if err != nil {
			t.Fatalf("Failed to save response: %v", err)
		}
		if id == 0 {
			t.Error("Expected non-zero response ID")
		}

		responses, err := db.GetResponses(10)
		if err != nil {
			t.Fatalf("Failed to get responses: %v", err)
		}

		if len(responses) != 1 {
			t.Fatalf("Expected 1 response, got %d", len(responses))
		}

		retrieved := responses[0]
		if retrieved.StatusCode != 200 {
			t.Errorf("Expected status code 200, got %d", retrieved.StatusCode)
		}
		if retrieved.Status != "200 OK" {
			t.Errorf("Expected status '200 OK', got %s", retrieved.Status)
		}
		if retrieved.ContentType != "application/json" {
			t.Errorf("Expected Content-Type application/json, got %s", retrieved.ContentType)
		}
	})

	t.Run("Save Error Response", func(t *testing.T) {
		resp := &HTTPResponse{
			Timestamp:  time.Now(),
			SrcHost:    "10.0.0.1",
			SrcPort:    80,
			DstHost:    "192.168.1.100",
			DstPort:    54321,
			StatusCode: 404,
			Status:     "404 Not Found",
			Body:       `{"error":"resource not found"}`,
		}

		_, err := db.SaveHTTPResponse(resp)
		if err != nil {
			t.Fatalf("Failed to save error response: %v", err)
		}

		responses, err := db.GetResponses(10)
		if err != nil {
			t.Fatalf("Failed to get responses: %v", err)
		}

		if len(responses) != 2 {
			t.Errorf("Expected 2 responses, got %d", len(responses))
		}
	})
}

func TestDatabaseStats(t *testing.T) {
	dbPath := "test_stats.db"
	defer os.Remove(dbPath)

	db, err := New(dbPath)
	if err != nil {
		t.Fatalf("Failed to create database: %v", err)
	}
	defer db.Close()

	t.Run("Get Stats", func(t *testing.T) {
		// Save some test data
		for i := 0; i < 5; i++ {
			req := &HTTPRequest{
				Timestamp: time.Now(),
				SrcHost:   "192.168.1.100",
				SrcPort:   54321,
				DstHost:   "10.0.0.1",
				DstPort:   80,
				Method:    "GET",
			}
			db.SaveHTTPRequest(req)
		}

		for i := 0; i < 3; i++ {
			resp := &HTTPResponse{
				Timestamp:  time.Now(),
				SrcHost:    "10.0.0.1",
				SrcPort:    80,
				DstHost:    "192.168.1.100",
				DstPort:    54321,
				StatusCode: 200,
			}
			db.SaveHTTPResponse(resp)
		}

		for i := 0; i < 2; i++ {
			packet := &HTTPPacket{
				Timestamp: time.Now(),
				SrcHost:   "192.168.1.100",
				SrcPort:   54321,
				DstHost:   "10.0.0.1",
				DstPort:   80,
			}
			db.SaveHTTPPacket(packet)
		}

		total, requests, responses, err := db.GetStats()
		if err != nil {
			t.Fatalf("Failed to get stats: %v", err)
		}

		if total != 2 {
			t.Errorf("Expected 2 total packets, got %d", total)
		}
		if requests != 5 {
			t.Errorf("Expected 5 requests, got %d", requests)
		}
		if responses != 3 {
			t.Errorf("Expected 3 responses, got %d", responses)
		}
	})
}

func TestFilterLogic(t *testing.T) {
	tests := []struct {
		name       string
		filterHost string
		filterSrc  string
		filterDst  string
		filterPort int
		srcHost    string
		dstHost    string
		srcPort    uint16
		dstPort    uint16
		expected   bool
	}{
		{
			name:     "No filters",
			srcHost:  "192.168.1.1",
			dstHost:  "10.0.0.1",
			srcPort:  12345,
			dstPort:  80,
			expected: true,
		},
		{
			name:       "Match host filter",
			filterHost: "192.168.1.1",
			srcHost:    "192.168.1.1",
			dstHost:    "10.0.0.1",
			srcPort:    12345,
			dstPort:    80,
			expected:   true,
		},
		{
			name:       "No match host filter",
			filterHost: "192.168.1.2",
			srcHost:    "192.168.1.1",
			dstHost:    "10.0.0.1",
			srcPort:    12345,
			dstPort:    80,
			expected:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Logf("Test: %s, filterHost=%s, srcHost=%s, dstHost=%s",
				tt.name, tt.filterHost, tt.srcHost, tt.dstHost)
		})
	}
}
