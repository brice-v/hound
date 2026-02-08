package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"hound/internal/config"
	"hound/internal/database"
	"hound/internal/hound"
)

var (
	cfg                   = &config.Config{}
	durationExplicitlySet = false

	rootCmd = &cobra.Command{
		Use:   "hound",
		Short: "HTTP packet sniffer and analyzer",
		Long: `Hound is a tool for capturing and analyzing HTTP traffic on your local machine.
		
It captures HTTP requests and responses, storing them in a SQLite database for later analysis.`,
		RunE: runHound,
	}
)

func init() {
	rootCmd.Flags().StringVarP(&cfg.Interface, "interface", "i", "", "Network interface to sniff (auto-detected if not specified)")
	rootCmd.Flags().StringVarP(&cfg.DBPath, "db", "d", "packets.db", "SQLite database path")
	rootCmd.Flags().IntVarP(&cfg.FilterPort, "port", "p", 0, "Filter by destination port (0 for all ports)")
	rootCmd.Flags().StringVar(&cfg.FilterHost, "host", "", "Filter by host/IP address")
	rootCmd.Flags().StringVar(&cfg.FilterSrcHost, "src", "", "Filter by source host/IP address")
	rootCmd.Flags().StringVar(&cfg.FilterDstHost, "dst", "", "Filter by destination host/IP address")
	rootCmd.Flags().BoolVar(&cfg.CaptureRequestBody, "capture-body", true, "Capture HTTP request bodies")
	rootCmd.Flags().BoolVar(&cfg.CaptureResponseBody, "capture-response", true, "Capture HTTP response bodies")
	rootCmd.Flags().IntVar(&cfg.MaxBodySize, "max-body", 1048576, "Maximum body size to capture in bytes")
	rootCmd.Flags().DurationVarP(&cfg.ListenDuration, "duration", "t", 5*time.Second, "Duration to listen (debug mode defaults to infinite)")
	rootCmd.Flags().StringVarP(&cfg.LogFile, "log", "l", "", "Log file path (default: stderr)")
	rootCmd.Flags().BoolVarP(&cfg.Verbose, "verbose", "v", false, "Enable verbose output")
	rootCmd.Flags().BoolVar(&cfg.InspectAllPorts, "all-ports", true, "Inspect all ports and filter HTTP traffic intelligently")
	rootCmd.Flags().BoolVar(&cfg.Debug, "debug", false, "Debug mode: capture all packets including non-HTTP traffic")
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runHound(cmd *cobra.Command, args []string) error {
	// Setup logging
	if cfg.LogFile != "" {
		f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
		if err != nil {
			return fmt.Errorf("failed to open log file: %w", err)
		}
		defer f.Close()
		log.SetOutput(f)
	} else {
		log.SetOutput(os.Stderr)
	}

	// Check if running with sufficient privileges
	if os.Geteuid() != 0 {
		color.Red("Error: Hound requires root privileges to capture packets.")
		color.Yellow("Please run with sudo:")
		color.Yellow("  sudo hound")
		return fmt.Errorf("insufficient privileges")
	}

	// Initialize database
	db, err := database.New(cfg.DBPath)
	if err != nil {
		log.Printf("ERROR: Failed to initialize database: %v", err)
		return fmt.Errorf("database initialization failed: %w", err)
	}
	defer db.Close()

	// Create hound instance
	h, err := hound.New(cfg, db)
	if err != nil {
		log.Printf("ERROR: Failed to create hound: %v", err)
		return fmt.Errorf("failed to create hound: %w", err)
	}
	defer h.Close()

	// Setup graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Channel to signal completion
	done := make(chan bool, 1)

	// Start hound in a goroutine
	go func() {
		if err := h.Start(); err != nil {
			log.Printf("ERROR: Hound error: %v", err)
		}
		done <- true
	}()

	// Print startup info
	printStartupInfo(h)

	// Setup timer for duration
	// In debug mode without explicit duration, run indefinitely until Ctrl+C
	var timer *time.Timer
	durationExplicitlySet = cmd.Flags().Changed("duration")
	infiniteMode := cfg.Debug && !durationExplicitlySet

	if infiniteMode {
		fmt.Printf("\nListening indefinitely in debug mode... (Press Ctrl+C to stop)\n\n")
	} else {
		timer = time.NewTimer(cfg.ListenDuration)
		defer timer.Stop()
		fmt.Printf("\nListening for %v... (Press Ctrl+C to stop early)\n\n", cfg.ListenDuration)
	}

	// Setup ticker for stats updates
	statsTicker := time.NewTicker(1 * time.Second)
	defer statsTicker.Stop()

	// Main event loop - different logic for infinite vs timed mode
	if infiniteMode {
		// Infinite mode: only listen for signals, done, and stats
		for {
			select {
			case <-sigChan:
				fmt.Println("\nReceived interrupt signal. Shutting down gracefully...")
				goto shutdown

			case <-done:
				goto shutdown

			case <-statsTicker.C:
				if cfg.IsDefault() || cfg.Verbose || cfg.Debug {
					printLiveStats(h)
				}
			}
		}
	} else {
		// Timed mode: also listen for timer
		for {
			select {
			case <-sigChan:
				fmt.Println("\nReceived interrupt signal. Shutting down gracefully...")
				goto shutdown

			case <-timer.C:
				fmt.Println("\nDuration reached. Shutting down...")
				goto shutdown

			case <-done:
				goto shutdown

			case <-statsTicker.C:
				if cfg.IsDefault() || cfg.Verbose || cfg.Debug {
					printLiveStats(h)
				}
			}
		}
	}

shutdown:
	printStats(h)
	fmt.Println(color.GreenString("✓ Capture complete"))
	return nil
}

func printStartupInfo(h *hound.Hound) {
	color.Cyan("╔════════════════════════════════════════════════╗")
	color.Cyan("║              Hound HTTP Sniffer                ║")
	color.Cyan("╚════════════════════════════════════════════════╝")
	fmt.Println()

	info := h.GetInfo()
	if info.Interface == "any" {
		color.White("Interface:     All interfaces (debug mode)")
	} else {
		color.White("Interface:     %s", info.Interface)
	}
	color.White("Database:      %s", cfg.DBPath)

	if cfg.Debug && !durationExplicitlySet {
		color.White("Duration:      Infinite (until Ctrl+C)")
	} else {
		color.White("Duration:      %v", cfg.ListenDuration)
	}

	if cfg.FilterPort != 0 {
		color.White("Port Filter:   %d", cfg.FilterPort)
	} else if cfg.Debug {
		color.White("Port Filter:   All ports (debug mode)")
	}
	if cfg.FilterHost != "" {
		color.White("Host Filter:   %s", cfg.FilterHost)
	}
	if cfg.FilterSrcHost != "" {
		color.White("Source Filter: %s", cfg.FilterSrcHost)
	}
	if cfg.FilterDstHost != "" {
		color.White("Dest Filter:   %s", cfg.FilterDstHost)
	}
	if cfg.Debug {
		color.Red("⚠ DEBUG MODE: Capturing ALL packets including non-HTTP traffic")
	}

	fmt.Println()
}

func printLiveStats(h *hound.Hound) {
	stats := h.GetStats()
	if stats.TotalPackets > 0 {
		if cfg.Debug {
			fmt.Printf("\rPackets: %d | HTTP Requests: %d | HTTP Responses: %d | Other: %d",
				stats.TotalPackets, stats.HTTPRequests, stats.HTTPResponses, stats.OtherPackets)
		} else {
			fmt.Printf("\rPackets: %d | HTTP Requests: %d | HTTP Responses: %d",
				stats.TotalPackets, stats.HTTPRequests, stats.HTTPResponses)
		}
	}
}

func printStats(h *hound.Hound) {
	stats := h.GetStats()
	fmt.Println()
	color.Cyan("═══════════════════════════════════════════════════")
	color.Cyan("                    Capture Stats                  ")
	color.Cyan("═══════════════════════════════════════════════════")
	color.White("Total Packets Processed: %d", stats.TotalPackets)
	color.Green("HTTP Requests Captured:  %d", stats.HTTPRequests)
	color.Green("HTTP Responses Captured: %d", stats.HTTPResponses)
	if cfg.Debug {
		color.Yellow("Other Packets Captured:  %d", stats.OtherPackets)
	}
	color.White("Data saved to:           %s", cfg.DBPath)
	color.Cyan("═══════════════════════════════════════════════════")
	fmt.Println()
}
