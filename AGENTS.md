# AGENTS.md - Hound HTTP Sniffer

This document provides guidance for AI agents working on the Hound codebase.

## Build & Test Commands

```bash
# Build the binary
go build -o hound .

# Run all tests
go test ./...

# Run tests with verbose output
go test ./... -v

# Run a single test
go test ./... -run TestName
go test . -run TestCLIHelp -v
go test ./internal/hound -run TestIsHTTPRequest -v

# Run tests with coverage
go test ./... -cover

# Run specific package tests
go test ./internal/database
go test ./internal/hound

# Clean test artifacts
rm -f *.db test_*.db
```

## Project Structure

```
.
├── main.go                 # CLI entry point using cobra
├── main_test.go           # CLI tests
├── internal/
│   ├── config/            # Configuration types
│   ├── database/          # SQLite storage layer
│   └── hound/            # Core packet capture logic
├── go.mod                # Dependencies
└── README.md             # User documentation
```

## Code Style Guidelines

### Imports
- Group imports: stdlib, external, internal
- Use blank line between groups:
```go
import (
    "fmt"
    "time"

    "github.com/spf13/cobra"

    "hound/internal/config"
)
```

### Naming Conventions
- **Exported types/functions**: PascalCase (e.g., `Hound`, `New()`)
- **Unexported**: camelCase (e.g., `processPacket`, `stopChan`)
- **Test functions**: Test + function name (e.g., `TestIsHTTPRequest`)
- **Test cases**: Use descriptive names with spaces in t.Run()
- **Struct tags**: snake_case for db/json fields

### Error Handling
- Always check errors and handle gracefully
- Use `fmt.Errorf("context: %w", err)` for error wrapping
- Log errors but don't panic in production code
- Return early on errors:
```go
if err != nil {
    return fmt.Errorf("failed to open: %w", err)
}
```

### Testing
- Use table-driven tests with `tests := []struct{...}{}`
- Use `t.Run(tt.name, func(t *testing.T){...})` for subtests
- Clean up test artifacts with `defer os.Remove()`
- Use temporary directories: `t.TempDir()`
- Test both success and failure cases

### Database
- Use `sql.Null*` types for nullable fields
- Always defer row/result closes
- Use parameterized queries with `?` placeholders
- Create indexes for frequently queried columns

### Configuration
- Add new flags in `init()` function
- Provide sensible defaults
- Use both long and short flags where appropriate
- Document flag behavior in help text

### Code Organization
- Keep functions focused and under 50 lines
- Use meaningful variable names
- Add comments for exported functions
- Use constants for magic numbers
- Prefer composition over inheritance

### Git
- Do not commit test database files (*.db)
- Do not commit the binary (hound)
- Run tests before committing changes

## Dependencies

Key external packages:
- `github.com/spf13/cobra` - CLI framework
- `github.com/google/gopacket` - Packet capture
- `github.com/mattn/go-sqlite3` - SQLite driver
- `github.com/fatih/color` - Terminal colors

## Requirements

- Go 1.21+
- libpcap-dev (for packet capture)
- Root privileges for packet capture

## Common Tasks

Adding a new CLI flag:
1. Add field to `config.Config` struct
2. Register in `init()` with appropriate default
3. Add test in `main_test.go`
4. Update README.md

Adding a new database table:
1. Create struct in `database/database.go`
2. Add CREATE TABLE to `createTables()`
3. Add Save/Get methods
4. Add tests in `database_test.go`

Adding packet processing:
1. Modify `processPacket()` in `hound.go`
2. Add any new detection functions
3. Update statistics counters
4. Add tests in `hound_test.go`