package hound

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"hound/internal/config"
	"hound/internal/database"
)

type Hound struct {
	config        *config.Config
	db            *database.DB
	handle        *pcap.Handle
	stopChan      chan bool
	interfaceName string
	sessionID     int64
	wg            sync.WaitGroup

	// Statistics
	statsMu       sync.RWMutex
	totalPackets  int64
	httpRequests  int64
	httpResponses int64
	otherPackets  int64
}

type Stream struct {
	netFlow       gopacket.Flow
	transportFlow gopacket.Flow
	data          []byte
	isRequest     bool
	isResponse    bool
	srcHost       string
	srcPort       uint16
	dstHost       string
	dstPort       uint16
}

type Stats struct {
	TotalPackets  int64
	HTTPRequests  int64
	HTTPResponses int64
	OtherPackets  int64
}

type Info struct {
	Interface string
}

func New(cfg *config.Config, db *database.DB) (*Hound, error) {
	iface := cfg.Interface
	if iface == "" {
		// In debug mode without explicit interface, capture from all interfaces
		if cfg.Debug {
			iface = "any"
		} else {
			iface = findActiveInterface()
			if iface == "" {
				return nil, fmt.Errorf("no active network interface found")
			}
		}
	}

	// Verify interface exists and is valid
	// Use 100ms timeout so we periodically check for stop signal
	handle, err := pcap.OpenLive(iface, 65536, true, 100*time.Millisecond)
	if err != nil {
		if strings.Contains(err.Error(), "permission denied") {
			return nil, fmt.Errorf("permission denied - hound requires root/admin privileges to capture packets")
		}
		if strings.Contains(err.Error(), "No such device") {
			return nil, fmt.Errorf("interface '%s' not found - available interfaces: %s", iface, listInterfaces())
		}
		return nil, fmt.Errorf("failed to open interface %s: %w", iface, err)
	}

	// Build BPF filter
	bpf := buildBPFFilter(cfg)

	if err := handle.SetBPFFilter(bpf); err != nil {
		handle.Close()
		return nil, fmt.Errorf("failed to set BPF filter: %w", err)
	}

	// Create capture session in database
	sessionID, err := db.CreateSession(iface, cfg.FilterPort, cfg.FilterHost)
	if err != nil {
		handle.Close()
		return nil, fmt.Errorf("failed to create capture session: %w", err)
	}

	return &Hound{
		config:        cfg,
		db:            db,
		handle:        handle,
		stopChan:      make(chan bool),
		interfaceName: iface,
		sessionID:     sessionID,
	}, nil
}

func buildBPFFilter(cfg *config.Config) string {
	// If a specific port is set, use that
	if cfg.FilterPort != 0 {
		return fmt.Sprintf("tcp port %d", cfg.FilterPort)
	}

	// In debug mode without a specific port, capture all TCP traffic
	if cfg.Debug {
		return "tcp"
	}

	// If inspecting all ports, capture all TCP traffic
	if cfg.InspectAllPorts {
		return "tcp"
	}

	// Default to common HTTP ports
	return "tcp port 80 or tcp port 8080 or tcp port 8000 or tcp port 3000"
}

func (h *Hound) Start() error {
	h.wg.Add(1)
	defer h.wg.Done()

	packetSource := gopacket.NewPacketSource(h.handle, h.handle.LinkType())
	packets := packetSource.Packets()

	streams := make(map[string]*Stream)

	for {
		select {
		case packet := <-packets:
			if packet == nil {
				return nil
			}
			atomic.AddInt64(&h.totalPackets, 1)
			h.processPacket(packet, streams)

		case <-h.stopChan:
			return nil
		}
	}
}

func (h *Hound) endSession() {
	h.db.EndSession(h.sessionID,
		atomic.LoadInt64(&h.totalPackets),
		atomic.LoadInt64(&h.httpRequests),
		atomic.LoadInt64(&h.httpResponses),
	)
}

func (h *Hound) Close() {
	select {
	case <-h.stopChan:
		// Already closed, just wait for goroutine to finish
		h.wg.Wait()
		return
	default:
		close(h.stopChan)
	}

	if h.handle != nil {
		h.handle.Close()
	}

	// Wait for the capture goroutine to finish
	h.wg.Wait()

	// End the session
	h.endSession()
}

func (h *Hound) GetStats() Stats {
	h.statsMu.RLock()
	defer h.statsMu.RUnlock()

	return Stats{
		TotalPackets:  atomic.LoadInt64(&h.totalPackets),
		HTTPRequests:  atomic.LoadInt64(&h.httpRequests),
		HTTPResponses: atomic.LoadInt64(&h.httpResponses),
		OtherPackets:  atomic.LoadInt64(&h.otherPackets),
	}
}

func (h *Hound) GetInfo() Info {
	return Info{
		Interface: h.interfaceName,
	}
}

func (h *Hound) GetSessionID() int64 {
	return h.sessionID
}

func (h *Hound) processPacket(packet gopacket.Packet, streams map[string]*Stream) {
	networkLayer := packet.NetworkLayer()
	transportLayer := packet.TransportLayer()

	if networkLayer == nil || transportLayer == nil {
		return
	}

	ipv4, ok := networkLayer.(*layers.IPv4)
	if !ok {
		return
	}

	tcp, ok := transportLayer.(*layers.TCP)
	if !ok {
		return
	}

	srcHost := ipv4.SrcIP.String()
	dstHost := ipv4.DstIP.String()
	srcPort := uint16(tcp.SrcPort)
	dstPort := uint16(tcp.DstPort)

	if !h.matchesFilter(srcHost, dstHost, srcPort, dstPort) {
		return
	}

	// Get payload from TCP layer
	payload := tcp.Payload
	if len(payload) == 0 {
		return
	}

	// Create stream key based on connection direction
	streamKey := h.getStreamKey(srcHost, dstHost, srcPort, dstPort)

	// Get or create stream
	stream, exists := streams[streamKey]
	if !exists {
		stream = &Stream{
			netFlow:       ipv4.NetworkFlow(),
			transportFlow: tcp.TransportFlow(),
			data:          make([]byte, 0),
			srcHost:       srcHost,
			srcPort:       srcPort,
			dstHost:       dstHost,
			dstPort:       dstPort,
		}
		streams[streamKey] = stream
	}

	// Check if this is a new HTTP message (not continuation of existing)
	isRequest := isHTTPRequest(payload)
	isResponse := isHTTPResponse(payload)

	// If we see a new HTTP message start, process any existing data first
	if (isRequest || isResponse) && len(stream.data) > 0 {
		h.processStreamData(stream, streams, streamKey)
		// Reset stream for new message
		stream.data = make([]byte, 0)
		stream.isRequest = isRequest
	}

	// If this looks like the start of HTTP traffic, mark the stream
	if isRequest || isResponse {
		stream.isRequest = isRequest
	}

	// Accumulate data
	stream.data = append(stream.data, payload...)

	// Try to process the stream if we have a complete HTTP message
	if stream.isRequest || stream.isResponse || isRequest || isResponse {
		h.processStreamData(stream, streams, streamKey)
	} else if h.config.Debug {
		// Debug mode: capture non-HTTP packets
		atomic.AddInt64(&h.otherPackets, 1)
		h.captureRawPacket(srcHost, dstHost, srcPort, dstPort, payload, "TCP")
	}
}

func (h *Hound) getStreamKey(srcHost, dstHost string, srcPort, dstPort uint16) string {
	// Normalize the key so both directions of a connection map to the same stream
	if srcHost < dstHost || (srcHost == dstHost && srcPort < dstPort) {
		return fmt.Sprintf("%s:%d-%s:%d", srcHost, srcPort, dstHost, dstPort)
	}
	return fmt.Sprintf("%s:%d-%s:%d", dstHost, dstPort, srcHost, srcPort)
}

func (h *Hound) processStreamData(stream *Stream, streams map[string]*Stream, streamKey string) {
	if len(stream.data) == 0 {
		return
	}

	data := stream.data

	// Check if it looks like HTTP traffic
	isRequest := isHTTPRequest(data)
	isResponse := isHTTPResponse(data)

	if !isRequest && !isResponse {
		return
	}

	if isRequest {
		atomic.AddInt64(&h.httpRequests, 1)
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			// Incomplete request, wait for more data
			return
		}

		// Build headers map
		headers := make(map[string][]string)
		for name, values := range req.Header {
			headers[name] = values
		}

		request := &database.HTTPRequest{
			Timestamp:     time.Now(),
			SrcHost:       stream.srcHost,
			SrcPort:       stream.srcPort,
			DstHost:       stream.dstHost,
			DstPort:       stream.dstPort,
			Method:        req.Method,
			RequestURI:    req.URL.Path,
			QueryParams:   req.URL.RawQuery,
			Headers:       headers,
			Host:          req.Host,
			UserAgent:     req.UserAgent(),
			ContentType:   req.Header.Get("Content-Type"),
			ContentLength: req.ContentLength,
		}

		if h.config.CaptureRequestBody && req.Body != nil {
			body, _ := io.ReadAll(io.LimitReader(req.Body, int64(h.config.MaxBodySize)))
			request.Body = string(body)
			req.Body.Close()
		}

		if req.Method == "POST" || req.Method == "PUT" || req.Method == "PATCH" {
			req.ParseForm()
			request.FormParams = req.Form.Encode()
		}

		if _, err := h.db.SaveHTTPRequest(request); err != nil {
			log.Printf("ERROR: Failed to save HTTP request: %v", err)
		}

		// Also save to legacy table for backward compatibility
		packet := &database.HTTPPacket{
			Timestamp:   request.Timestamp,
			SrcHost:     stream.srcHost,
			SrcPort:     stream.srcPort,
			DstHost:     stream.dstHost,
			DstPort:     stream.dstPort,
			Method:      req.Method,
			RequestURI:  req.URL.Path,
			QueryParams: req.URL.RawQuery,
			FormParams:  request.FormParams,
			RequestBody: request.Body,
		}
		h.db.SaveHTTPPacket(packet)

		// Clear processed data from stream
		stream.data = make([]byte, 0)

	} else if isResponse {
		atomic.AddInt64(&h.httpResponses, 1)
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
		if err != nil {
			// Incomplete response, wait for more data
			return
		}

		// Build headers map
		headers := make(map[string][]string)
		for name, values := range resp.Header {
			headers[name] = values
		}

		response := &database.HTTPResponse{
			Timestamp:     time.Now(),
			SrcHost:       stream.srcHost,
			SrcPort:       stream.srcPort,
			DstHost:       stream.dstHost,
			DstPort:       stream.dstPort,
			StatusCode:    resp.StatusCode,
			Status:        resp.Status,
			Headers:       headers,
			ContentType:   resp.Header.Get("Content-Type"),
			ContentLength: resp.ContentLength,
		}

		if h.config.CaptureResponseBody && resp.Body != nil {
			var reader io.ReadCloser = resp.Body
			if resp.Header.Get("Content-Encoding") == "gzip" {
				reader, _ = gzip.NewReader(resp.Body)
			}
			if reader != nil {
				body, _ := io.ReadAll(io.LimitReader(reader, int64(h.config.MaxBodySize)))
				response.Body = string(body)
				reader.Close()
			}
			resp.Body.Close()
		}

		if _, err := h.db.SaveHTTPResponse(response); err != nil {
			log.Printf("ERROR: Failed to save HTTP response: %v", err)
		}

		// Also save to legacy table for backward compatibility
		packet := &database.HTTPPacket{
			Timestamp:    response.Timestamp,
			SrcHost:      stream.srcHost,
			SrcPort:      stream.srcPort,
			DstHost:      stream.dstHost,
			DstPort:      stream.dstPort,
			ResponseType: resp.Header.Get("Content-Type"),
			ResponseBody: response.Body,
		}
		h.db.SaveHTTPPacket(packet)

		// Clear processed data from stream
		stream.data = make([]byte, 0)
	}
}

func (h *Hound) matchesFilter(srcHost, dstHost string, srcPort, dstPort uint16) bool {
	cfg := h.config

	if cfg.FilterHost != "" {
		if srcHost != cfg.FilterHost && dstHost != cfg.FilterHost {
			return false
		}
	}

	if cfg.FilterSrcHost != "" && srcHost != cfg.FilterSrcHost {
		return false
	}

	if cfg.FilterDstHost != "" && dstHost != cfg.FilterDstHost {
		return false
	}

	if cfg.FilterPort != 0 && dstPort != uint16(cfg.FilterPort) && srcPort != uint16(cfg.FilterPort) {
		return false
	}

	return true
}

func (h *Hound) captureRawPacket(srcHost, dstHost string, srcPort, dstPort uint16, payload []byte, protocol string) {
	// Limit payload size to store
	maxPayload := h.config.MaxBodySize
	if len(payload) > maxPayload {
		payload = payload[:maxPayload]
	}

	// Convert payload to hex for storage
	payloadHex := hex.EncodeToString(payload)

	// Create info string with payload preview
	info := fmt.Sprintf("Non-HTTP %s traffic: %d bytes", protocol, len(payload))
	if len(payload) > 0 {
		// Show first 50 bytes as preview
		previewLen := 50
		if len(payload) < previewLen {
			previewLen = len(payload)
		}
		preview := string(payload[:previewLen])
		// Clean up non-printable characters
		preview = strings.Map(func(r rune) rune {
			if r < 32 || r > 126 {
				return '.'
			}
			return r
		}, preview)
		info = fmt.Sprintf("Non-HTTP %s traffic: %d bytes | Preview: %s", protocol, len(payload), preview)
	}

	rawPacket := &database.RawPacket{
		Timestamp:   time.Now(),
		SrcHost:     srcHost,
		SrcPort:     srcPort,
		DstHost:     dstHost,
		DstPort:     dstPort,
		Protocol:    protocol,
		PayloadSize: len(payload),
		PayloadHex:  payloadHex,
		Info:        info,
		SessionID:   h.sessionID,
	}

	if _, err := h.db.SaveRawPacket(rawPacket); err != nil {
		log.Printf("ERROR: Failed to save raw packet: %v", err)
	} else {
		log.Printf("DEBUG: Captured raw packet: %s", info)
	}
}

func isHTTPRequest(data []byte) bool {
	methods := []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH "}
	for _, method := range methods {
		if bytes.HasPrefix(data, []byte(method)) {
			return true
		}
	}
	return false
}

func isHTTPResponse(data []byte) bool {
	return bytes.HasPrefix(data, []byte("HTTP/"))
}

func findActiveInterface() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}

	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}

		return iface.Name
	}

	return ""
}

func listInterfaces() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "unable to list interfaces"
	}

	var names []string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			names = append(names, iface.Name)
		}
	}

	return strings.Join(names, ", ")
}

func parseQueryParams(rawQuery string) string {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return rawQuery
	}
	return values.Encode()
}

func truncateString(s string, maxLen int) string {
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}
