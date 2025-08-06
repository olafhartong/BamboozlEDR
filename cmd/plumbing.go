package cmd

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modAdvapi32             = syscall.NewLazyDLL("advapi32.dll")
	procEventRegister       = modAdvapi32.NewProc("EventRegister")
	procEventUnregister     = modAdvapi32.NewProc("EventUnregister")
	procEventWrite          = modAdvapi32.NewProc("EventWrite")
	procEventActivityId     = modAdvapi32.NewProc("EventActivityIdControl")
	procOpenProcessToken    = modAdvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation = modAdvapi32.NewProc("GetTokenInformation")
	modOle32                = syscall.NewLazyDLL("ole32.dll")
	procCoCreateGuid        = modOle32.NewProc("CoCreateGuid")
	modUser32               = syscall.NewLazyDLL("user32.dll")
	procGetAsyncKeyState    = modUser32.NewProc("GetAsyncKeyState")
	modKernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetCurrentProcess   = modKernel32.NewProc("GetCurrentProcess")
)

const VK_ESCAPE = 0x1B

// Constants for administrator privilege checking
const (
	TOKEN_QUERY            = 0x0008
	TokenElevationType     = 18
	TokenElevationTypeFull = 2
)

// ProviderStats tracks statistics for each ETW provider
type ProviderStats struct {
	Name     string
	Success  int64
	Failures int64
	Rate     float64 // events per second
	LastTime time.Time
	mutex    sync.RWMutex
}

// Global stats tracking
var providerStats = make(map[string]*ProviderStats)
var statsMutex sync.RWMutex

// InitializeProviderStats sets up stats tracking for all providers
func InitializeProviderStats() {
	statsMutex.Lock()
	defer statsMutex.Unlock()

	providers := []string{
		"Antimalware-Threat",
		"Antimalware-Benign",
		"LDAP-Client",
		"TCP/IP-Network",
		"WMI-Activity",
		"AMSI-Events",
		"DPAPI-Crypto",
		"PowerShell-Commandlet",
		"PowerShell-Amsi",
		"CodeIntegrity",
	}

	for _, name := range providers {
		providerStats[name] = &ProviderStats{
			Name:     name,
			Success:  0,
			Failures: 0,
			Rate:     0.0,
			LastTime: time.Now(),
		}
	}
}

// UpdateProviderStats updates statistics for a provider
func UpdateProviderStats(providerName string, success bool) {
	statsMutex.RLock()
	stats, exists := providerStats[providerName]
	statsMutex.RUnlock()

	if !exists {
		return
	}

	stats.mutex.Lock()
	defer stats.mutex.Unlock()

	now := time.Now()
	timeDiff := now.Sub(stats.LastTime).Seconds()

	if success {
		stats.Success++
	} else {
		stats.Failures++
	}

	// Calculate rate (events per second) every 100 events
	if (stats.Success+stats.Failures)%100 == 0 && timeDiff > 0 {
		stats.Rate = 100.0 / timeDiff
		stats.LastTime = now
	}
}

// ClearScreen clears the terminal screen
func ClearScreen() {
	fmt.Print("\033[2J\033[H")
}

// DisplayProviderStats shows a real-time table of provider statistics
func DisplayProviderStats() {
	ClearScreen()

	fmt.Println("┌─────────────────────┬──────────┬──────────┬──────────┬─────────────┐")
	fmt.Println("│ Provider            │ Success  │ Failures │ Total    │ Rate (eps)  │")
	fmt.Println("├─────────────────────┼──────────┼──────────┼──────────┼─────────────┤")

	statsMutex.RLock()
	defer statsMutex.RUnlock()

	totalSuccess := int64(0)
	totalFailures := int64(0)

	for _, stats := range providerStats {
		stats.mutex.RLock()
		success := stats.Success
		failures := stats.Failures
		total := success + failures
		rate := stats.Rate
		stats.mutex.RUnlock()

		totalSuccess += success
		totalFailures += failures

		fmt.Printf("│ %-19s │ %8d │ %8d │ %8d │ %8.1f    │\n",
			stats.Name, success, failures, total, rate)
	}

	fmt.Println("├─────────────────────┼──────────┼──────────┼──────────┼─────────────┤")
	fmt.Printf("│ %-19s │ %8d │ %8d │ %8d │ %-11s │\n",
		"TOTAL", totalSuccess, totalFailures, totalSuccess+totalFailures, "")
	fmt.Println("└─────────────────────┴──────────┴──────────┴──────────┴─────────────┘")
	fmt.Println()
	fmt.Println("Press ESC to stop Buffer Overflow...")
	fmt.Printf("Last updated: %s\n", time.Now().Format("15:04:05"))
}

// StartTUIUpdater starts a goroutine that updates the TUI display
func StartTUIUpdater(stopChan chan bool) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			DisplayProviderStats()
		case <-stopChan:
			return
		}
	}
}

// IsEscapePressed checks if the escape key is currently pressed
func IsEscapePressed() bool {
	ret, _, _ := procGetAsyncKeyState.Call(uintptr(VK_ESCAPE))
	// Check if the key is currently pressed (bit 15 set)
	return (ret & 0x8000) != 0
}

type GUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type ProcessEntry32 struct {
	Size              uint32
	CntUsage          uint32
	ProcessID         uint32
	DefaultHeapID     uintptr
	ModuleID          uint32
	ThreadCount       uint32
	ParentProcessID   uint32
	PriorityClassBase int32
	Flags             uint32
	ExeFile           [260]uint16
}

type EventDescriptor struct {
	Id      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type EventDataDescriptor struct {
	Ptr  uint64
	Size uint32
	Type uint32
}

// GUID pool for high-performance event generation
type GuidPool struct {
	guids []GUID
	index int
	size  int
}

var globalGuidPool *GuidPool

// InitializeGuidPool creates a pool of pre-generated GUIDs for performance
func InitializeGuidPool(size int) {
	globalGuidPool = &GuidPool{
		guids: make([]GUID, size),
		index: 0,
		size:  size,
	}

	// Pre-generate all GUIDs
	for i := 0; i < size; i++ {
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&globalGuidPool.guids[i])))
		if hr != 0 {
			log.Printf("Failed to pre-generate GUID %d: %d", i, hr)
		}
	}
	log.Printf("Initialized GUID pool with %d GUIDs", size)
}

// GetNextGuid returns the next GUID from the pool (cycling)
func GetNextGuid() *GUID {
	if globalGuidPool == nil {
		InitializeGuidPool(10000) // Default pool size
	}

	guid := &globalGuidPool.guids[globalGuidPool.index]
	globalGuidPool.index = (globalGuidPool.index + 1) % globalGuidPool.size
	return guid
}

// Pre-computed UTF16 strings for common values
var (
	precomputedStrings = map[string][]uint16{
		"ImInYourLogsNow":     syscall.StringToUTF16("ImInYourLogsNow"),
		"PropertyBag":         syscall.StringToUTF16("PropertyBag"),
		"file":                syscall.StringToUTF16("file"),
		"0":                   syscall.StringToUTF16("0"),
		"|":                   syscall.StringToUTF16("|"),
		"SchemaParamFilePath": syscall.StringToUTF16("SchemaParamFilePath"),
	}
)

// GetPrecomputedUTF16 returns pre-converted UTF16 string or converts on demand
func GetPrecomputedUTF16(s string) []uint16 {
	if utf16, exists := precomputedStrings[s]; exists {
		return utf16
	}
	return syscall.StringToUTF16(s)
}

// GetProviderStatsTable returns the statistics table as a formatted string for TUI display
func GetProviderStatsTable() string {
	statsMutex.RLock()
	defer statsMutex.RUnlock()

	var result strings.Builder

	result.WriteString("┌────────────────────────┬──────────┬──────────┬──────────┬─────────────┐\n")
	result.WriteString("│ Provider               │ Success  │ Failures │ Total    │ Rate (eps)  │\n")
	result.WriteString("├────────────────────────┼──────────┼──────────┼──────────┼─────────────┤\n")

	totalSuccess := int64(0)
	totalFailures := int64(0)

	// Specific order for providers
	providerOrder := []string{
		"Antimalware-Threat",
		"Antimalware-Benign",
		"LDAP-Client",
		"TCP/IP-Network",
		"WMI-Activity",
		"AMSI-Events",
		"DPAPI-Crypto",
		"PowerShell-Commandlet",
		"PowerShell-Amsi",
	}

	for _, name := range providerOrder {
		if stats, exists := providerStats[name]; exists {
			stats.mutex.RLock()
			success := stats.Success
			failures := stats.Failures
			total := success + failures
			rate := stats.Rate
			stats.mutex.RUnlock()

			totalSuccess += success
			totalFailures += failures

			result.WriteString(fmt.Sprintf("│ %-22s │ %8d │ %8d │ %8d │ %8.1f    │\n",
				name, success, failures, total, rate))
		}
	}

	result.WriteString("├────────────────────────┼──────────┼──────────┼──────────┼─────────────┤\n")
	result.WriteString(fmt.Sprintf("│ %-22s │ %8d │ %8d │ %8d │ %-11s │\n",
		"TOTAL", totalSuccess, totalFailures, totalSuccess+totalFailures, ""))
	result.WriteString("└────────────────────────┴──────────┴──────────┴──────────┴─────────────┘\n")
	result.WriteString(fmt.Sprintf("Last updated: %s", time.Now().Format("15:04:05")))

	return result.String()
}

// GetWindowsErrorDescription returns a descriptive name for Windows error codes
func GetWindowsErrorDescription(errorCode uint32) string {
	switch errorCode {
	case 0:
		return "ERROR_SUCCESS (0)"
	case 1:
		return "ERROR_INVALID_FUNCTION (1)"
	case 2:
		return "ERROR_FILE_NOT_FOUND (2)"
	case 3:
		return "ERROR_PATH_NOT_FOUND (3)"
	case 4:
		return "ERROR_TOO_MANY_OPEN_FILES (4)"
	case 5:
		return "ERROR_ACCESS_DENIED (5)"
	case 6:
		return "ERROR_INVALID_HANDLE (6)"
	case 7:
		return "ERROR_ARENA_TRASHED (7)"
	case 8:
		return "ERROR_NOT_ENOUGH_MEMORY (8)"
	case 9:
		return "ERROR_INVALID_BLOCK (9)"
	case 10:
		return "ERROR_BAD_ENVIRONMENT (10)"
	case 11:
		return "ERROR_BAD_FORMAT (11)"
	case 12:
		return "ERROR_INVALID_ACCESS (12)"
	case 13:
		return "ERROR_INVALID_DATA (13)"
	case 14:
		return "ERROR_OUTOFMEMORY (14)"
	case 50:
		return "ERROR_NOT_SUPPORTED (50)"
	case 87:
		return "ERROR_INVALID_PARAMETER (87)"
	case 122:
		return "ERROR_INSUFFICIENT_BUFFER (122)"
	case 183:
		return "ERROR_ALREADY_EXISTS (183)"
	case 234:
		return "ERROR_MORE_DATA (234)"
	case 534:
		return "ERROR_ARITHMETIC_OVERFLOW (534)"
	case 1450:
		return "ERROR_NO_SYSTEM_RESOURCES (1450)"
	case 1816:
		return "ERROR_NOT_ENOUGH_QUOTA (1816)"
	// ETW-specific error codes
	case 0x80070005:
		return "E_ACCESSDENIED (0x80070005)"
	case 0x80070008:
		return "E_OUTOFMEMORY (0x80070008)"
	case 0x80070057:
		return "E_INVALIDARG (0x80070057)"
	case 0x8007007A:
		return "ERROR_INSUFFICIENT_BUFFER (0x8007007A)"
	case 0x800700EA:
		return "ERROR_MORE_DATA (0x800700EA)"
	case 0xC0000005:
		return "STATUS_ACCESS_VIOLATION (0xC0000005)"
	case 0xC000009A:
		return "STATUS_INSUFFICIENT_RESOURCES (0xC000009A)"
	case 0xC0000017:
		return "STATUS_NO_MEMORY (0xC0000017)"
	case 0xC000016A:
		return "STATUS_LOG_FILE_FULL (0xC000016A)"
	default:
		return fmt.Sprintf("UNKNOWN_ERROR (%d)", errorCode)
	}
}

// IsRunningAsAdmin checks if the current process is running with administrator privileges
func IsRunningAsAdmin() bool {
	currentProcess, _, _ := procGetCurrentProcess.Call()
	if currentProcess == 0 {
		return false
	}

	var token syscall.Handle
	ret, _, _ := procOpenProcessToken.Call(
		currentProcess,
		TOKEN_QUERY,
		uintptr(unsafe.Pointer(&token)),
	)
	if ret == 0 {
		return false
	}
	defer syscall.CloseHandle(token)

	var elevationType uint32
	var returnedLen uint32
	ret, _, _ = procGetTokenInformation.Call(
		uintptr(token),
		TokenElevationType,
		uintptr(unsafe.Pointer(&elevationType)),
		4, // sizeof(uint32)
		uintptr(unsafe.Pointer(&returnedLen)),
	)
	if ret == 0 {
		return false
	}

	return elevationType == TokenElevationTypeFull
}
