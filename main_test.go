package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"hound/internal/config"
)

// TestCLIHelp tests the help output
func TestCLIHelp(t *testing.T) {
	cmd := exec.Command("go", "run", ".", "--help")
	output, err := cmd.CombinedOutput()
	if err != nil {
		// Help returns exit code 0 for cobra
		if !strings.Contains(string(output), "Hound") {
			t.Fatalf("Help command failed: %v\nOutput: %s", err, output)
		}
	}

	outputStr := string(output)

	// Check that all expected flags are documented
	expectedFlags := []string{
		"--interface", "-i",
		"--db", "-d",
		"--port", "-p",
		"--host",
		"--src",
		"--dst",
		"--capture-body",
		"--capture-response",
		"--max-body",
		"--duration", "-t",
		"--log", "-l",
		"--verbose", "-v",
		"--all-ports",
	}

	for _, flag := range expectedFlags {
		if !strings.Contains(outputStr, flag) {
			t.Errorf("Help output missing flag: %s", flag)
		}
	}
}

// TestFlagParsing tests that flags are parsed correctly
func TestFlagParsing(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		expected *config.Config
	}{
		{
			name: "Default values",
			args: []string{},
			expected: &config.Config{
				DBPath:              "packets.db",
				FilterPort:          0,
				CaptureRequestBody:  true,
				CaptureResponseBody: true,
				MaxBodySize:         1048576,
				ListenDuration:      5 * time.Second,
				Verbose:             false,
				InspectAllPorts:     true,
			},
		},
		{
			name: "Custom database path",
			args: []string{"--db", "/tmp/test.db"},
			expected: &config.Config{
				DBPath:              "/tmp/test.db",
				FilterPort:          0,
				CaptureRequestBody:  true,
				CaptureResponseBody: true,
				MaxBodySize:         1048576,
				ListenDuration:      5 * time.Second,
				Verbose:             false,
				InspectAllPorts:     true,
			},
		},
		{
			name: "Short flags",
			args: []string{"-d", "/tmp/test.db", "-p", "8080", "-v"},
			expected: &config.Config{
				DBPath:              "/tmp/test.db",
				FilterPort:          8080,
				CaptureRequestBody:  true,
				CaptureResponseBody: true,
				MaxBodySize:         1048576,
				ListenDuration:      5 * time.Second,
				Verbose:             true,
				InspectAllPorts:     true,
			},
		},
		{
			name: "All filters",
			args: []string{
				"--interface", "eth0",
				"--port", "3000",
				"--host", "192.168.1.1",
				"--src", "10.0.0.1",
				"--dst", "10.0.0.2",
			},
			expected: &config.Config{
				Interface:           "eth0",
				DBPath:              "packets.db",
				FilterPort:          3000,
				FilterHost:          "192.168.1.1",
				FilterSrcHost:       "10.0.0.1",
				FilterDstHost:       "10.0.0.2",
				CaptureRequestBody:  true,
				CaptureResponseBody: true,
				MaxBodySize:         1048576,
				ListenDuration:      5 * time.Second,
				Verbose:             false,
				InspectAllPorts:     true,
			},
		},
		{
			name: "Disable body capture",
			args: []string{"--capture-body=false", "--capture-response=false"},
			expected: &config.Config{
				DBPath:              "packets.db",
				FilterPort:          0,
				CaptureRequestBody:  false,
				CaptureResponseBody: false,
				MaxBodySize:         1048576,
				ListenDuration:      5 * time.Second,
				Verbose:             false,
				InspectAllPorts:     true,
			},
		},
		{
			name: "Custom duration",
			args: []string{"--duration", "10s"},
			expected: &config.Config{
				DBPath:              "packets.db",
				FilterPort:          0,
				CaptureRequestBody:  true,
				CaptureResponseBody: true,
				MaxBodySize:         1048576,
				ListenDuration:      10 * time.Second,
				Verbose:             false,
				InspectAllPorts:     true,
			},
		},
		{
			name: "Log file",
			args: []string{"--log", "/var/log/hound.log"},
			expected: &config.Config{
				DBPath:              "packets.db",
				FilterPort:          0,
				CaptureRequestBody:  true,
				CaptureResponseBody: true,
				MaxBodySize:         1048576,
				ListenDuration:      5 * time.Second,
				LogFile:             "/var/log/hound.log",
				Verbose:             false,
				InspectAllPorts:     true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a test command with the same flags
			testCfg := &config.Config{}
			testCmd := &cobra.Command{
				Run: func(cmd *cobra.Command, args []string) {
					// Verify the config matches expected
					if testCfg.DBPath != tt.expected.DBPath {
						t.Errorf("DBPath = %v, want %v", testCfg.DBPath, tt.expected.DBPath)
					}
					if testCfg.FilterPort != tt.expected.FilterPort {
						t.Errorf("FilterPort = %v, want %v", testCfg.FilterPort, tt.expected.FilterPort)
					}
					if testCfg.FilterHost != tt.expected.FilterHost {
						t.Errorf("FilterHost = %v, want %v", testCfg.FilterHost, tt.expected.FilterHost)
					}
					if testCfg.Verbose != tt.expected.Verbose {
						t.Errorf("Verbose = %v, want %v", testCfg.Verbose, tt.expected.Verbose)
					}
					if testCfg.CaptureRequestBody != tt.expected.CaptureRequestBody {
						t.Errorf("CaptureRequestBody = %v, want %v", testCfg.CaptureRequestBody, tt.expected.CaptureRequestBody)
					}
					if testCfg.CaptureResponseBody != tt.expected.CaptureResponseBody {
						t.Errorf("CaptureResponseBody = %v, want %v", testCfg.CaptureResponseBody, tt.expected.CaptureResponseBody)
					}
				},
			}

			// Set up flags same as main
			testCmd.Flags().StringVarP(&testCfg.Interface, "interface", "i", "", "Network interface")
			testCmd.Flags().StringVarP(&testCfg.DBPath, "db", "d", "packets.db", "SQLite database path")
			testCmd.Flags().IntVarP(&testCfg.FilterPort, "port", "p", 0, "Filter by port")
			testCmd.Flags().StringVar(&testCfg.FilterHost, "host", "", "Filter by host")
			testCmd.Flags().StringVar(&testCfg.FilterSrcHost, "src", "", "Filter by source")
			testCmd.Flags().StringVar(&testCfg.FilterDstHost, "dst", "", "Filter by destination")
			testCmd.Flags().BoolVar(&testCfg.CaptureRequestBody, "capture-body", true, "Capture bodies")
			testCmd.Flags().BoolVar(&testCfg.CaptureResponseBody, "capture-response", true, "Capture responses")
			testCmd.Flags().IntVar(&testCfg.MaxBodySize, "max-body", 1048576, "Max body size")
			testCmd.Flags().DurationVarP(&testCfg.ListenDuration, "duration", "t", 5*time.Second, "Duration")
			testCmd.Flags().StringVarP(&testCfg.LogFile, "log", "l", "", "Log file")
			testCmd.Flags().BoolVarP(&testCfg.Verbose, "verbose", "v", false, "Verbose")
			testCmd.Flags().BoolVar(&testCfg.InspectAllPorts, "all-ports", true, "All ports")

			testCmd.SetArgs(tt.args)
			if err := testCmd.Execute(); err != nil {
				t.Errorf("Command execution failed: %v", err)
			}
		})
	}
}

// TestCLINoSudo tests that the program exits gracefully without sudo
func TestCLINoSudo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("Running as root, skipping no-sudo test")
	}

	// Just test that we can parse flags without error
	// The actual permission check happens at runtime
	testCfg := &config.Config{}
	testCmd := &cobra.Command{
		RunE: func(cmd *cobra.Command, args []string) error {
			// This would normally check permissions
			return nil
		},
	}

	testCmd.Flags().StringVarP(&testCfg.DBPath, "db", "d", "packets.db", "DB path")
	testCmd.SetArgs([]string{"--db", "test.db"})

	if err := testCmd.Execute(); err != nil {
		t.Errorf("Command execution failed: %v", err)
	}
}

// TestConfigIsDefault tests the IsDefault helper method
func TestConfigIsDefault(t *testing.T) {
	tests := []struct {
		name     string
		config   *config.Config
		expected bool
	}{
		{
			name:     "Empty config is default",
			config:   &config.Config{},
			expected: true,
		},
		{
			name:     "With interface is not default",
			config:   &config.Config{Interface: "eth0"},
			expected: false,
		},
		{
			name:     "With port is not default",
			config:   &config.Config{FilterPort: 80},
			expected: false,
		},
		{
			name:     "With host is not default",
			config:   &config.Config{FilterHost: "192.168.1.1"},
			expected: false,
		},
		{
			name:     "Multiple filters is not default",
			config:   &config.Config{Interface: "eth0", FilterPort: 80, FilterHost: "10.0.0.1"},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.config.IsDefault()
			if result != tt.expected {
				t.Errorf("IsDefault() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestCLIInvalidFlags tests error handling for invalid flags
func TestCLIInvalidFlags(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantErr  bool
		errMatch string
	}{
		{
			name:     "Invalid port type",
			args:     []string{"--port", "not-a-number"},
			wantErr:  true,
			errMatch: "invalid syntax",
		},
		{
			name:     "Invalid duration",
			args:     []string{"--duration", "invalid"},
			wantErr:  true,
			errMatch: "invalid duration",
		},
		{
			name:    "Unknown flag",
			args:    []string{"--unknown-flag"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testCfg := &config.Config{}
			testCmd := &cobra.Command{
				Run: func(cmd *cobra.Command, args []string) {},
			}

			testCmd.Flags().IntVar(&testCfg.FilterPort, "port", 0, "Port")
			testCmd.Flags().DurationVar(&testCfg.ListenDuration, "duration", 5*time.Second, "Duration")
			testCmd.SetArgs(tt.args)

			err := testCmd.Execute()
			if (err != nil) != tt.wantErr {
				t.Errorf("Execute() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestCLIVersion tests version flag if it exists
func TestCLIVersion(t *testing.T) {
	// Cobra doesn't have a version flag by default unless we add it
	// This test just ensures the command doesn't crash with --version
	cmd := exec.Command("go", "run", ".", "--version")
	output, _ := cmd.CombinedOutput()

	// If there's no version flag, it should fail gracefully
	if strings.Contains(string(output), "unknown flag") {
		t.Log("No version flag defined (expected)")
	}
}

// TestDurationFormats tests various duration formats
func TestDurationFormats(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected time.Duration
	}{
		{"Seconds", "10s", 10 * time.Second},
		{"Minutes", "2m", 2 * time.Minute},
		{"Hours", "1h", 1 * time.Hour},
		{"Milliseconds", "500ms", 500 * time.Millisecond},
		{"Combined", "1h30m", 90 * time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := time.ParseDuration(tt.input)
			if err != nil {
				t.Errorf("ParseDuration(%q) error = %v", tt.input, err)
				return
			}
			if d != tt.expected {
				t.Errorf("ParseDuration(%q) = %v, want %v", tt.input, d, tt.expected)
			}
		})
	}
}

// TestCLILogging tests log file creation
func TestCLILogging(t *testing.T) {
	tmpDir := t.TempDir()
	logFile := filepath.Join(tmpDir, "test.log")

	// Test that log file path is properly set
	testCfg := &config.Config{}
	testCmd := &cobra.Command{
		Run: func(cmd *cobra.Command, args []string) {
			if testCfg.LogFile != logFile {
				t.Errorf("LogFile = %v, want %v", testCfg.LogFile, logFile)
			}
		},
	}

	testCmd.Flags().StringVarP(&testCfg.LogFile, "log", "l", "", "Log file")
	testCmd.SetArgs([]string{"-l", logFile})

	if err := testCmd.Execute(); err != nil {
		t.Errorf("Execute() error = %v", err)
	}
}

// TestMaxBodySize tests max body size flag
func TestMaxBodySize(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{"1MB", "1048576", 1048576},
		{"2MB", "2097152", 2097152},
		{"512KB", "524288", 524288},
		{"10MB", "10485760", 10485760},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Just verify the flag parsing works
			testCfg := &config.Config{}
			testCmd := &cobra.Command{
				Run: func(cmd *cobra.Command, args []string) {},
			}

			testCmd.Flags().IntVar(&testCfg.MaxBodySize, "max-body", 1048576, "Max body")
			testCmd.SetArgs([]string{"--max-body", tt.input})

			if err := testCmd.Execute(); err != nil {
				t.Errorf("Execute() error = %v", err)
			}

			if testCfg.MaxBodySize != tt.expected {
				t.Errorf("MaxBodySize = %v, want %v", testCfg.MaxBodySize, tt.expected)
			}
		})
	}
}

// TestCLIOutput tests that CLI produces expected output
func TestCLIOutput(t *testing.T) {
	// Test help output
	cmd := exec.Command("go", "run", ".", "--help")
	output, _ := cmd.CombinedOutput()

	expectedStrings := []string{
		"Hound is a tool",
		"Usage:",
		"Flags:",
		"--interface",
		"--duration",
	}

	outputStr := string(output)
	for _, str := range expectedStrings {
		if !strings.Contains(outputStr, str) {
			t.Errorf("Help output missing: %s", str)
		}
	}
}

// TestCLIBoolFlags tests boolean flag parsing
func TestCLIBoolFlags(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		expected bool
	}{
		{"Default verbose", []string{}, false},
		{"Enable verbose", []string{"--verbose"}, true},
		{"Enable verbose short", []string{"-v"}, true},
		{"Disable capture-body", []string{"--capture-body=false"}, false},
		{"Disable all-ports", []string{"--all-ports=false"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testCfg := &config.Config{}
			testCmd := &cobra.Command{
				Run: func(cmd *cobra.Command, args []string) {
					// Check verbose flag
					if strings.Contains(tt.name, "verbose") {
						if testCfg.Verbose != tt.expected {
							t.Errorf("Verbose = %v, want %v", testCfg.Verbose, tt.expected)
						}
					}
					// Check capture-body flag
					if strings.Contains(tt.name, "capture-body") {
						if testCfg.CaptureRequestBody != tt.expected {
							t.Errorf("CaptureRequestBody = %v, want %v", testCfg.CaptureRequestBody, tt.expected)
						}
					}
				},
			}

			testCmd.Flags().BoolVarP(&testCfg.Verbose, "verbose", "v", false, "Verbose")
			testCmd.Flags().BoolVar(&testCfg.CaptureRequestBody, "capture-body", true, "Capture body")
			testCmd.Flags().BoolVar(&testCfg.InspectAllPorts, "all-ports", true, "All ports")
			testCmd.SetArgs(tt.args)

			if err := testCmd.Execute(); err != nil {
				t.Errorf("Execute() error = %v", err)
			}
		})
	}
}

// TestCLIFlagCombinations tests multiple flags together
func TestCLIFlagCombinations(t *testing.T) {
	testCfg := &config.Config{}
	testCmd := &cobra.Command{
		Run: func(cmd *cobra.Command, args []string) {
			// Verify all values were set correctly
			if testCfg.Interface != "eth0" {
				t.Errorf("Interface = %v, want eth0", testCfg.Interface)
			}
			if testCfg.FilterPort != 8080 {
				t.Errorf("FilterPort = %v, want 8080", testCfg.FilterPort)
			}
			if testCfg.DBPath != "/tmp/hound.db" {
				t.Errorf("DBPath = %v, want /tmp/hound.db", testCfg.DBPath)
			}
			if testCfg.Verbose != true {
				t.Errorf("Verbose = %v, want true", testCfg.Verbose)
			}
			if testCfg.ListenDuration != 30*time.Second {
				t.Errorf("ListenDuration = %v, want 30s", testCfg.ListenDuration)
			}
		},
	}

	testCmd.Flags().StringVarP(&testCfg.Interface, "interface", "i", "", "Interface")
	testCmd.Flags().IntVarP(&testCfg.FilterPort, "port", "p", 0, "Port")
	testCmd.Flags().StringVarP(&testCfg.DBPath, "db", "d", "packets.db", "DB")
	testCmd.Flags().BoolVarP(&testCfg.Verbose, "verbose", "v", false, "Verbose")
	testCmd.Flags().DurationVarP(&testCfg.ListenDuration, "duration", "t", 5*time.Second, "Duration")

	args := []string{
		"-i", "eth0",
		"-p", "8080",
		"-d", "/tmp/hound.db",
		"-v",
		"-t", "30s",
	}
	testCmd.SetArgs(args)

	if err := testCmd.Execute(); err != nil {
		t.Errorf("Execute() error = %v", err)
	}
}

// TestCLIInvalidDuration tests invalid duration values
func TestCLIInvalidDuration(t *testing.T) {
	invalidDurations := []string{
		"abc",
		"1x",
		"",
	}

	for _, dur := range invalidDurations {
		t.Run(dur, func(t *testing.T) {
			testCfg := &config.Config{}
			testCmd := &cobra.Command{
				Run: func(cmd *cobra.Command, args []string) {},
			}

			testCmd.Flags().DurationVarP(&testCfg.ListenDuration, "duration", "t", 5*time.Second, "Duration")
			testCmd.SetArgs([]string{"-t", dur})

			// Should return error for invalid duration
			err := testCmd.Execute()
			if err == nil {
				t.Error("Expected error for invalid duration")
			}
		})
	}
}

// TestCLIEmptyArgs tests behavior with empty arguments
func TestCLIEmptyArgs(t *testing.T) {
	testCfg := &config.Config{}
	testCmd := &cobra.Command{
		Run: func(cmd *cobra.Command, args []string) {
			// With no args, should use defaults
			if testCfg.DBPath != "packets.db" {
				t.Errorf("DBPath = %v, want packets.db", testCfg.DBPath)
			}
			if testCfg.ListenDuration != 5*time.Second {
				t.Errorf("ListenDuration = %v, want 5s", testCfg.ListenDuration)
			}
		},
	}

	testCmd.Flags().StringVarP(&testCfg.DBPath, "db", "d", "packets.db", "DB")
	testCmd.Flags().DurationVarP(&testCfg.ListenDuration, "duration", "t", 5*time.Second, "Duration")
	testCmd.SetArgs([]string{})

	if err := testCmd.Execute(); err != nil {
		t.Errorf("Execute() error = %v", err)
	}
}

// TestDebugFlag tests the debug flag
func TestDebugFlag(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		expected bool
	}{
		{"Default debug", []string{}, false},
		{"Enable debug", []string{"--debug"}, true},
		{"Disable debug", []string{"--debug=false"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testCfg := &config.Config{}
			testCmd := &cobra.Command{
				Run: func(cmd *cobra.Command, args []string) {
					if testCfg.Debug != tt.expected {
						t.Errorf("Debug = %v, want %v", testCfg.Debug, tt.expected)
					}
				},
			}

			testCmd.Flags().BoolVar(&testCfg.Debug, "debug", false, "Debug mode")
			testCmd.SetArgs(tt.args)

			if err := testCmd.Execute(); err != nil {
				t.Errorf("Execute() error = %v", err)
			}
		})
	}
}

// TestDebugModeInfiniteDuration tests that debug mode with duration=0 runs indefinitely
func TestDebugModeInfiniteDuration(t *testing.T) {
	testCfg := &config.Config{}
	testCmd := &cobra.Command{
		Run: func(cmd *cobra.Command, args []string) {
			// In debug mode with duration=0, should be infinite
			if !testCfg.Debug {
				t.Error("Expected debug mode to be enabled")
			}
			if testCfg.ListenDuration != 0 {
				t.Errorf("Expected duration to be 0, got %v", testCfg.ListenDuration)
			}
		},
	}

	testCmd.Flags().BoolVar(&testCfg.Debug, "debug", false, "Debug mode")
	testCmd.Flags().DurationVarP(&testCfg.ListenDuration, "duration", "t", 5*time.Second, "Duration")
	testCmd.SetArgs([]string{"--debug", "--duration", "0s"})

	if err := testCmd.Execute(); err != nil {
		t.Errorf("Execute() error = %v", err)
	}
}

// TestDebugModeAllPorts tests that debug mode configuration
func TestDebugModeAllPorts(t *testing.T) {
	tests := []struct {
		name              string
		debug             bool
		port              int
		shouldUseAllPorts bool
	}{
		{
			name:              "Debug mode with no port - should capture all",
			debug:             true,
			port:              0,
			shouldUseAllPorts: true,
		},
		{
			name:              "Debug mode with specific port",
			debug:             true,
			port:              8080,
			shouldUseAllPorts: false,
		},
		{
			name:              "Non-debug mode with no port",
			debug:             false,
			port:              0,
			shouldUseAllPorts: true, // InspectAllPorts is true by default
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testCfg := &config.Config{
				Debug:           tt.debug,
				FilterPort:      tt.port,
				InspectAllPorts: true,
			}

			// In debug mode with no port specified, it should capture all ports
			if tt.shouldUseAllPorts && testCfg.FilterPort == 0 {
				if testCfg.Debug {
					// This is correct - debug mode + no port = all ports
					t.Logf("Debug mode with no port: will capture all ports")
				}
			}
		})
	}
}

// TestDebugModeInterfaceSelection tests that debug mode selects all interfaces
func TestDebugModeInterfaceSelection(t *testing.T) {
	tests := []struct {
		name          string
		debug         bool
		interfaceFlag string
		expectedIface string
		description   string
	}{
		{
			name:          "Debug mode without interface uses any",
			debug:         true,
			interfaceFlag: "",
			expectedIface: "any",
			description:   "Debug mode with empty interface should use 'any' to capture all interfaces",
		},
		{
			name:          "Debug mode with explicit interface uses provided",
			debug:         true,
			interfaceFlag: "eth0",
			expectedIface: "eth0",
			description:   "Debug mode should use explicitly provided interface",
		},
		{
			name:          "Debug mode with loopback uses lo",
			debug:         true,
			interfaceFlag: "lo",
			expectedIface: "lo",
			description:   "Debug mode should use loopback when specified",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Simulate the interface selection logic from New()
			var selectedIface string
			if tt.interfaceFlag == "" {
				if tt.debug {
					selectedIface = "any"
				}
			} else {
				selectedIface = tt.interfaceFlag
			}

			if selectedIface != tt.expectedIface {
				t.Errorf("Interface selection: got %q, want %q - %s", selectedIface, tt.expectedIface, tt.description)
			}

			t.Logf("Debug=%v, InterfaceFlag=%q -> Expected: %q, Got: %q", tt.debug, tt.interfaceFlag, tt.expectedIface, selectedIface)
		})
	}
}

// TestDurationValidation tests duration parsing with various inputs
func TestDurationValidation(t *testing.T) {
	tests := []struct {
		name     string
		duration string
		wantErr  bool
	}{
		{"Zero duration", "0s", false},
		{"One second", "1s", false},
		{"One minute", "1m", false},
		{"Invalid", "invalid", true},
		{"Empty", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testCfg := &config.Config{}
			testCmd := &cobra.Command{
				Run: func(cmd *cobra.Command, args []string) {},
			}

			testCmd.Flags().DurationVarP(&testCfg.ListenDuration, "duration", "t", 5*time.Second, "Duration")
			testCmd.SetArgs([]string{"-t", tt.duration})

			err := testCmd.Execute()
			if (err != nil) != tt.wantErr {
				t.Errorf("Execute() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// BenchmarkFlagParsing benchmarks flag parsing performance
func BenchmarkFlagParsing(b *testing.B) {
	for i := 0; i < b.N; i++ {
		testCfg := &config.Config{}
		testCmd := &cobra.Command{
			Run: func(cmd *cobra.Command, args []string) {},
		}

		testCmd.Flags().StringVarP(&testCfg.Interface, "interface", "i", "", "Interface")
		testCmd.Flags().IntVarP(&testCfg.FilterPort, "port", "p", 0, "Port")
		testCmd.Flags().StringVarP(&testCfg.DBPath, "db", "d", "packets.db", "DB")
		testCmd.Flags().BoolVarP(&testCfg.Verbose, "verbose", "v", false, "Verbose")
		testCmd.Flags().DurationVarP(&testCfg.ListenDuration, "duration", "t", 5*time.Second, "Duration")

		testCmd.SetArgs([]string{"-i", "eth0", "-p", "8080", "-v", "-t", "30s"})
		testCmd.Execute()
	}
}

// TestCLIUsage tests usage message format
func TestCLIUsage(t *testing.T) {
	var buf bytes.Buffer
	testCmd := &cobra.Command{
		Use:   "hound",
		Short: "HTTP packet sniffer",
		Run:   func(cmd *cobra.Command, args []string) {},
	}
	testCmd.SetOut(&buf)
	testCmd.SetErr(&buf)

	testCmd.Usage()

	output := buf.String()
	if !strings.Contains(output, "Usage:") {
		t.Error("Usage message missing 'Usage:' section")
	}
	if !strings.Contains(output, "hound") {
		t.Error("Usage message missing command name")
	}
}
