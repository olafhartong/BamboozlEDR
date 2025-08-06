package cmd

import (
	"fmt"
	"log"
	"syscall"
	"unsafe"
)

var (
	modAdvapi32ETW     = syscall.NewLazyDLL("advapi32.dll")
	procStartTraceW    = modAdvapi32ETW.NewProc("StartTraceW")
	procStopTraceW     = modAdvapi32ETW.NewProc("StopTraceW")
	procControlTraceW  = modAdvapi32ETW.NewProc("ControlTraceW")
	procEnableTraceEx2 = modAdvapi32ETW.NewProc("EnableTraceEx2")
	procQueryTraceW    = modAdvapi32ETW.NewProc("QueryTraceW")
	procFlushTraceW    = modAdvapi32ETW.NewProc("FlushTraceW")
)

// ETW constants
const (
	EVENT_TRACE_CONTROL_QUERY = 0
	EVENT_TRACE_CONTROL_STOP  = 1
	EVENT_TRACE_CONTROL_FLUSH = 3

	EVENT_TRACE_REAL_TIME_MODE   = 0x00000100
	EVENT_TRACE_USE_PAGED_MEMORY = 0x01000000

	TRACE_LEVEL_VERBOSE     = 5
	TRACE_LEVEL_INFORMATION = 4
	TRACE_LEVEL_WARNING     = 3
	TRACE_LEVEL_ERROR       = 2
	TRACE_LEVEL_CRITICAL    = 1

	ENABLE_TRACE_PARAMETERS_VERSION = 2
)

// ETW structures
type EVENT_TRACE_PROPERTIES struct {
	Wnode               WNODE_HEADER
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadId      syscall.Handle
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type WNODE_HEADER struct {
	BufferSize        uint32
	ProviderId        uint32
	HistoricalContext uint64
	KernelHandle      syscall.Handle
	Guid              GUID
	ClientContext     uint32
	Flags             uint32
}

type ENABLE_TRACE_PARAMETERS struct {
	Version          uint32
	EnableProperty   uint32
	ControlFlags     uint32
	SourceId         GUID
	EnableFilterDesc uintptr
	FilterDescCount  uint32
}

// Comprehensive Security ETW Provider GUIDs
var BufferOverflowProviders = []GUID{
	// Microsoft-Windows-Antimalware: 751ef305-6c6e-4fed-b847-02ef79d26aef
	{0x751ef305, 0x6c6e, 0x4fed, [8]byte{0xb8, 0x47, 0x02, 0xef, 0x79, 0xd2, 0x6a, 0xef}},
	// Microsoft-Windows-LDAP-Client: 099614a5-5dd7-4788-8bc9-e29f43db28fc
	{0x099614a5, 0x5dd7, 0x4788, [8]byte{0x8b, 0xc9, 0xe2, 0x9f, 0x43, 0xdb, 0x28, 0xfc}},
	// Microsoft-Windows-TCPIP: 2f07e2ee-15db-40f1-90ef-9d7ba282188a
	{0x2f07e2ee, 0x15db, 0x40f1, [8]byte{0x90, 0xef, 0x9d, 0x7b, 0xa2, 0x82, 0x18, 0x8a}},
	// Microsoft-Windows-WMI-Activity: 1418ef04-b0b4-4623-bf7e-d74ab47bbdaa
	{0x1418ef04, 0xb0b4, 0x4623, [8]byte{0xbf, 0x7e, 0xd7, 0x4a, 0xb4, 0x7b, 0xbd, 0xaa}},
	// Microsoft-Windows-AMSI: 2a576b87-09a7-520e-c21a-4942f0271d67
	{0x2a576b87, 0x09a7, 0x520e, [8]byte{0xc2, 0x1a, 0x49, 0x42, 0xf0, 0x27, 0x1d, 0x67}},
	// Microsoft-Windows-Crypto-DPAPI-Events: 89fe8f40-cdce-464e-8217-15ef97d4c7c3
	{0x89fe8f40, 0xcdce, 0x464e, [8]byte{0x82, 0x17, 0x15, 0xef, 0x97, 0xd4, 0xc7, 0xc3}},
	// Microsoft-Windows-PowerShell: a0c1853b-5c40-4b15-8766-3cf1c58f985a
	{0xa0c1853b, 0x5c40, 0x4b15, [8]byte{0x87, 0x66, 0x3c, 0xf1, 0xc5, 0x8f, 0x98, 0x5a}},
	// Microsoft-Windows-Security-Auditing: 54849625-5478-4994-a5ba-3e3b0328c30d
	{0x54849625, 0x5478, 0x4994, [8]byte{0xa5, 0xba, 0x3e, 0x3b, 0x03, 0x28, 0xc3, 0x0d}},
	// Application Error: a0e9b465-b939-57d7-b27d-95d8e925ff57
	{0xa0e9b465, 0xb939, 0x57d7, [8]byte{0xb2, 0x7d, 0x95, 0xd8, 0xe9, 0x25, 0xff, 0x57}},
	// Microsoft-Antimalware-Engine: 0a002690-3839-4e3a-b3b6-96d8df868d99
	{0x0a002690, 0x3839, 0x4e3a, [8]byte{0xb3, 0xb6, 0x96, 0xd8, 0xdf, 0x86, 0x8d, 0x99}},
	// Microsoft-Antimalware-RTP: 8e92deef-5e17-413b-b927-59b2f06a3cfc
	{0x8e92deef, 0x5e17, 0x413b, [8]byte{0xb9, 0x27, 0x59, 0xb2, 0xf0, 0x6a, 0x3c, 0xfc}},
	// Microsoft-Antimalware-UacScan: d37e7910-79c8-57c4-da77-52bb646364cd
	{0xd37e7910, 0x79c8, 0x57c4, [8]byte{0xda, 0x77, 0x52, 0xbb, 0x64, 0x63, 0x64, 0xcd}},
	// Microsoft-Windows-AppLocker: cbda4dbf-8d5d-4f69-9578-be14aa540d22
	{0xcbda4dbf, 0x8d5d, 0x4f69, [8]byte{0x95, 0x78, 0xbe, 0x14, 0xaa, 0x54, 0x0d, 0x22}},
	// Microsoft-Windows-Bluetooth-Policy: 0602ecef-6381-4bc0-aeda-eb9bb919b276
	{0x0602ecef, 0x6381, 0x4bc0, [8]byte{0xae, 0xda, 0xeb, 0x9b, 0xb9, 0x19, 0xb2, 0x76}},
	// Microsoft-Windows-CodeIntegrity: 4ee76bd8-3cf4-44a0-a0ac-3937643e37a3
	{0x4ee76bd8, 0x3cf4, 0x44a0, [8]byte{0xa0, 0xac, 0x39, 0x37, 0x64, 0x3e, 0x37, 0xa3}},
	// Microsoft-Windows-EDP-Audit-Regular: 50f99b2d-96d2-421f-be4c-222c4140da9f
	{0x50f99b2d, 0x96d2, 0x421f, [8]byte{0xbe, 0x4c, 0x22, 0x2c, 0x41, 0x40, 0xda, 0x9f}},
	// Microsoft-Windows-EDP-Audit-TCB: 287d59b6-79ba-4741-a08b-2fedeede6435
	{0x287d59b6, 0x79ba, 0x4741, [8]byte{0xa0, 0x8b, 0x2f, 0xed, 0xee, 0xde, 0x64, 0x35}},
	// Microsoft-Windows-IE-SmartScreen: 52f82079-1974-4c67-81da-807b892778bb
	{0x52f82079, 0x1974, 0x4c67, [8]byte{0x81, 0xda, 0x80, 0x7b, 0x89, 0x27, 0x78, 0xbb}},
	// Microsoft-Windows-LiveId: 05f02597-fe85-4e67-8542-69567ab8fd4f
	{0x05f02597, 0xfe85, 0x4e67, [8]byte{0x85, 0x42, 0x69, 0x56, 0x7a, 0xb8, 0xfd, 0x4f}},
	// Microsoft-Windows-NTLM: ac43300d-5fcc-4800-8e99-1bd3f85f0320
	{0xac43300d, 0x5fcc, 0x4800, [8]byte{0x8e, 0x99, 0x1b, 0xd3, 0xf8, 0x5f, 0x03, 0x20}},
	// Microsoft-Windows-PrintService: 747ef6fd-e535-4d16-b510-42c90f6873a1
	{0x747ef6fd, 0xe535, 0x4d16, [8]byte{0xb5, 0x10, 0x42, 0xc9, 0x0f, 0x68, 0x73, 0xa1}},
	// Microsoft-Windows-RPC: 6ad52b32-d609-4be9-ae07-ce8dae937e39
	{0x6ad52b32, 0xd609, 0x4be9, [8]byte{0xae, 0x07, 0xce, 0x8d, 0xae, 0x93, 0x7e, 0x39}},
	// Microsoft-Windows-RemoteDesktopServices-RdpCoreTS: 1139c61b-b549-4251-8ed3-27250a1edec8
	{0x1139c61b, 0xb549, 0x4251, [8]byte{0x8e, 0xd3, 0x27, 0x25, 0x0a, 0x1e, 0xde, 0xc8}},
	// Microsoft-Windows-Services: 0063715b-eeda-4007-9429-ad526f62696e
	{0x0063715b, 0xeeda, 0x4007, [8]byte{0x94, 0x29, 0xad, 0x52, 0x6f, 0x62, 0x69, 0x6e}},
	// Microsoft-Windows-Shell-Core: 30336ed4-e327-447c-9de0-51b652c86108
	{0x30336ed4, 0xe327, 0x447c, [8]byte{0x9d, 0xe0, 0x51, 0xb6, 0x52, 0xc8, 0x61, 0x08}},
	// Microsoft-Windows-SmartScreen: 3cb2a168-fe34-4a4e-bdad-dcf422f34473
	{0x3cb2a168, 0xfe34, 0x4a4e, [8]byte{0xbd, 0xad, 0xdc, 0xf4, 0x22, 0xf3, 0x44, 0x73}},
	// Microsoft-Windows-VHDMP: e2816346-87f4-4f85-95c3-0c79409aa89d
	{0xe2816346, 0x87f4, 0x4f85, [8]byte{0x95, 0xc3, 0x0c, 0x79, 0x40, 0x9a, 0xa8, 0x9d}},
	// Microsoft-Windows-WER-Diag: ad8aa069-a01b-40a0-ba40-948d1d8dedc5
	{0xad8aa069, 0xa01b, 0x40a0, [8]byte{0xba, 0x40, 0x94, 0x8d, 0x1d, 0x8d, 0xed, 0xc5}},
	// Microsoft-Windows-Windows Defender: 11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78
	{0x11cd958a, 0xc507, 0x4ef3, [8]byte{0xb3, 0xf2, 0x5f, 0xd9, 0xdf, 0xbd, 0x2c, 0x78}},
}

var BufferOverflowProviderNames = []string{
	"Microsoft-Windows-Antimalware",
	"Microsoft-Windows-LDAP-Client",
	"Microsoft-Windows-TCPIP",
	"Microsoft-Windows-WMI-Activity",
	"Microsoft-Windows-AMSI",
	"Microsoft-Windows-Crypto-DPAPI-Events",
	"Microsoft-Windows-PowerShell",
	"Microsoft-Windows-Security-Auditing",
	"Application Error",
	"Microsoft-Antimalware-Engine",
	"Microsoft-Antimalware-RTP",
	"Microsoft-Antimalware-UacScan",
	"Microsoft-Windows-AppLocker",
	"Microsoft-Windows-Bluetooth-Policy",
	"Microsoft-Windows-CodeIntegrity",
	"Microsoft-Windows-EDP-Audit-Regular",
	"Microsoft-Windows-EDP-Audit-TCB",
	"Microsoft-Windows-IE-SmartScreen",
	"Microsoft-Windows-LiveId",
	"Microsoft-Windows-NTLM",
	"Microsoft-Windows-PrintService",
	"Microsoft-Windows-RPC",
	"Microsoft-Windows-RemoteDesktopServices-RdpCoreTS",
	"Microsoft-Windows-Services",
	"Microsoft-Windows-Shell-Core",
	"Microsoft-Windows-SmartScreen",
	"Microsoft-Windows-VHDMP",
	"Microsoft-Windows-WER-Diag",
	"Microsoft-Windows-Windows Defender",
}

// Global trace session handle
var traceHandle uint64 = 0
var isTraceSessionActive = false

// CheckExistingETWSession checks if NotMDE session already exists and updates state
func CheckExistingETWSession() {
	log.Println("🔍 Checking for existing NotMDE ETW trace session...")

	sessionName := syscall.StringToUTF16Ptr("NotMDE")
	propsSize := uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{})) + uint32(len("NotMDE")+1)*2
	propsPtr := make([]byte, propsSize)
	props := (*EVENT_TRACE_PROPERTIES)(unsafe.Pointer(&propsPtr[0]))
	props.Wnode.BufferSize = propsSize
	props.LoggerNameOffset = uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{}))

	// Try to query the session - if it exists, this will succeed
	ret, _, _ := procQueryTraceW.Call(
		0, // Use session name instead of handle
		uintptr(unsafe.Pointer(sessionName)),
		uintptr(unsafe.Pointer(props)),
	)

	if ret == 0 {
		// Session exists!
		log.Println("⚠️  Found existing NotMDE trace session")
		log.Printf("   - Current Buffers: %d", props.NumberOfBuffers)
		log.Printf("   - Free Buffers: %d", props.FreeBuffers)
		log.Printf("   - Events Lost: %d", props.EventsLost)

		// Try to get the handle for the existing session
		traceHandle = uint64(props.Wnode.HistoricalContext)
		isTraceSessionActive = true

		log.Println("✅ Connected to existing NotMDE session")
		log.Println("💡 Use toggle to stop the existing session if needed")
	} else if ret == 2 { // ERROR_FILE_NOT_FOUND - session doesn't exist
		log.Println("✅ No existing NotMDE session found - ready to start new session")
		isTraceSessionActive = false
		traceHandle = 0
	} else {
		log.Printf("⚠️  Unable to query NotMDE session status (error: 0x%x)", ret)
		log.Println("💡 Assuming no session exists")
		isTraceSessionActive = false
		traceHandle = 0
	}
}

// StartETWTraceSession starts the NotMDE real-time trace session
func StartETWTraceSession() error {
	// Check if session already exists
	if isTraceSessionActive && traceHandle != 0 {
		log.Println("⚠️  NotMDE session already active - skipping start")
		return nil
	}

	log.Println("🔍 Starting NotMDE ETW trace session...")
	log.Println("📊 Session Parameters:")
	log.Println("   - Session Name: NotMDE")
	log.Println("   - Buffer Size: 128 KB")
	log.Println("   - Min Buffers: 20, Max Buffers: 100")
	log.Println("   - Flush Timer: 10 seconds")
	log.Printf("   - Monitoring %d comprehensive ETW providers", len(BufferOverflowProviders))

	// Session name as UTF-16
	sessionName := syscall.StringToUTF16Ptr("NotMDE")

	// Calculate structure size (need extra space for session name)
	propsSize := uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{})) + uint32(len("NotMDE")+1)*2

	// Allocate memory for EVENT_TRACE_PROPERTIES + session name
	propsPtr := make([]byte, propsSize)
	props := (*EVENT_TRACE_PROPERTIES)(unsafe.Pointer(&propsPtr[0]))

	// Initialize the structure
	props.Wnode.BufferSize = propsSize
	props.Wnode.Flags = 0x00020000 // WNODE_FLAG_TRACED_GUID

	// Configure trace session parameters as specified
	props.BufferSize = 128     // 128 KB buffer size
	props.MinimumBuffers = 20  // Minimum 20 buffers
	props.MaximumBuffers = 100 // Maximum 100 buffers
	props.FlushTimer = 10      // Flush every 10 seconds
	props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_USE_PAGED_MEMORY
	props.LoggerNameOffset = uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{}))

	// Copy session name to the end of the structure
	nameOffset := unsafe.Sizeof(EVENT_TRACE_PROPERTIES{})
	copy(propsPtr[nameOffset:], (*(*[256]byte)(unsafe.Pointer(sessionName)))[:])

	// Start the trace session
	ret, _, err := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&traceHandle)),
		uintptr(unsafe.Pointer(sessionName)),
		uintptr(unsafe.Pointer(props)),
	)

	if ret != 0 {
		return fmt.Errorf("failed to start ETW trace session NotMDE: %s, %v", GetWindowsErrorDescription(uint32(ret)), err)
	}

	log.Printf("✅ NotMDE trace session started successfully (Handle: 0x%x)", traceHandle)

	// Enable all comprehensive security providers
	log.Println("🔗 Enabling comprehensive security ETW providers...")
	for i, providerGuid := range BufferOverflowProviders {
		err := enableProvider(providerGuid, BufferOverflowProviderNames[i])
		if err != nil {
			log.Printf("⚠️  Warning: Failed to enable provider %s: %v", BufferOverflowProviderNames[i], err)
		} else {
			log.Printf("✅ Enabled provider: %s", BufferOverflowProviderNames[i])
		}
	}

	log.Println("🚀 NotMDE trace session is now monitoring comprehensive security ETW providers!")
	log.Println("💡 Use StopETWTraceSession() to stop monitoring")

	return nil
}

// enableProvider enables a specific ETW provider for the trace session
func enableProvider(providerGuid GUID, providerName string) error {
	var enableParams ENABLE_TRACE_PARAMETERS
	enableParams.Version = ENABLE_TRACE_PARAMETERS_VERSION
	enableParams.EnableProperty = 0 // No special properties
	enableParams.ControlFlags = 0   // No special control flags

	// Enable the provider with VERBOSE level to capture all events
	ret, _, err := procEnableTraceEx2.Call(
		uintptr(traceHandle),
		uintptr(unsafe.Pointer(&providerGuid)),
		1, // EVENT_CONTROL_CODE_ENABLE_PROVIDER
		TRACE_LEVEL_VERBOSE,
		0, // Any keyword
		0, // Any keyword
		0, // Timeout (0 = default)
		uintptr(unsafe.Pointer(&enableParams)),
	)

	if ret != 0 {
		return fmt.Errorf("EnableTraceEx2 failed: %s, %v", GetWindowsErrorDescription(uint32(ret)), err)
	}

	return nil
}

// StopETWTraceSession stops the NotMDE trace session
func StopETWTraceSession() error {
	if traceHandle == 0 {
		return fmt.Errorf("no active trace session to stop")
	}

	log.Println("🛑 Stopping NotMDE ETW trace session...")

	// Disable all providers first
	log.Println("🔌 Disabling comprehensive security ETW providers...")
	for i, providerGuid := range BufferOverflowProviders {
		err := disableProvider(providerGuid, BufferOverflowProviderNames[i])
		if err != nil {
			log.Printf("⚠️  Warning: Failed to disable provider %s: %v", BufferOverflowProviderNames[i], err)
		} else {
			log.Printf("✅ Disabled provider: %s", BufferOverflowProviderNames[i])
		}
	}

	// Stop the trace session
	sessionName := syscall.StringToUTF16Ptr("NotMDE")
	propsSize := uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{})) + uint32(len("NotMDE")+1)*2
	propsPtr := make([]byte, propsSize)
	props := (*EVENT_TRACE_PROPERTIES)(unsafe.Pointer(&propsPtr[0]))
	props.Wnode.BufferSize = propsSize
	props.LoggerNameOffset = uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{}))

	ret, _, err := procStopTraceW.Call(
		uintptr(traceHandle),
		uintptr(unsafe.Pointer(sessionName)),
		uintptr(unsafe.Pointer(props)),
	)

	if ret != 0 {
		return fmt.Errorf("failed to stop ETW trace session: %s, %v", GetWindowsErrorDescription(uint32(ret)), err)
	}

	log.Printf("✅ NotMDE trace session stopped successfully")
	log.Printf("📊 Session Statistics:")
	log.Printf("   - Buffers Used: %d", props.NumberOfBuffers)
	log.Printf("   - Free Buffers: %d", props.FreeBuffers)
	log.Printf("   - Events Lost: %d", props.EventsLost)
	log.Printf("   - Buffers Written: %d", props.BuffersWritten)

	traceHandle = 0
	return nil
}

// disableProvider disables a specific ETW provider
func disableProvider(providerGuid GUID, providerName string) error {
	var enableParams ENABLE_TRACE_PARAMETERS
	enableParams.Version = ENABLE_TRACE_PARAMETERS_VERSION

	// Disable the provider
	ret, _, err := procEnableTraceEx2.Call(
		uintptr(traceHandle),
		uintptr(unsafe.Pointer(&providerGuid)),
		0, // EVENT_CONTROL_CODE_DISABLE_PROVIDER
		0, // Level (ignored for disable)
		0, // Any keyword (ignored for disable)
		0, // Any keyword (ignored for disable)
		0, // Timeout
		uintptr(unsafe.Pointer(&enableParams)),
	)

	if ret != 0 {
		return fmt.Errorf("EnableTraceEx2 disable failed: 0x%x, %v", ret, err)
	}

	return nil
}

// QueryETWTraceSession queries the current status of the NotMDE trace session
func QueryETWTraceSession() error {
	if traceHandle == 0 {
		return fmt.Errorf("no active trace session")
	}

	log.Println("📋 Querying NotMDE ETW trace session status...")

	sessionName := syscall.StringToUTF16Ptr("NotMDE")
	propsSize := uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{})) + uint32(len("NotMDE")+1)*2
	propsPtr := make([]byte, propsSize)
	props := (*EVENT_TRACE_PROPERTIES)(unsafe.Pointer(&propsPtr[0]))
	props.Wnode.BufferSize = propsSize
	props.LoggerNameOffset = uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{}))

	ret, _, err := procQueryTraceW.Call(
		uintptr(traceHandle),
		uintptr(unsafe.Pointer(sessionName)),
		uintptr(unsafe.Pointer(props)),
	)

	if ret != 0 {
		return fmt.Errorf("failed to query ETW trace session: 0x%x, %v", ret, err)
	}

	log.Println("📊 NotMDE Trace Session Status:")
	log.Printf("   - Session Handle: 0x%x", traceHandle)
	log.Printf("   - Buffer Size: %d KB", props.BufferSize)
	log.Printf("   - Min Buffers: %d, Max Buffers: %d", props.MinimumBuffers, props.MaximumBuffers)
	log.Printf("   - Flush Timer: %d seconds", props.FlushTimer)
	log.Printf("   - Current Buffers: %d", props.NumberOfBuffers)
	log.Printf("   - Free Buffers: %d", props.FreeBuffers)
	log.Printf("   - Events Lost: %d", props.EventsLost)
	log.Printf("   - Buffers Written: %d", props.BuffersWritten)
	log.Printf("   - Log Buffers Lost: %d", props.LogBuffersLost)
	log.Printf("   - Real-time Buffers Lost: %d", props.RealTimeBuffersLost)

	return nil
}

// FlushETWTraceSession manually flushes the trace buffers
func FlushETWTraceSession() error {
	if traceHandle == 0 {
		return fmt.Errorf("no active trace session")
	}

	log.Println("💨 Flushing NotMDE ETW trace buffers...")

	sessionName := syscall.StringToUTF16Ptr("NotMDE")
	propsSize := uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{})) + uint32(len("NotMDE")+1)*2
	propsPtr := make([]byte, propsSize)
	props := (*EVENT_TRACE_PROPERTIES)(unsafe.Pointer(&propsPtr[0]))
	props.Wnode.BufferSize = propsSize
	props.LoggerNameOffset = uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{}))

	ret, _, err := procFlushTraceW.Call(
		uintptr(traceHandle),
		uintptr(unsafe.Pointer(sessionName)),
		uintptr(unsafe.Pointer(props)),
	)

	if ret != 0 {
		return fmt.Errorf("failed to flush ETW trace session: 0x%x, %v", ret, err)
	}

	log.Println("✅ NotMDE trace buffers flushed successfully")
	return nil
}

// WriteETWTraceSession toggles the NotMDE trace session on/off
func WriteETWTraceSession() {
	if !isTraceSessionActive {
		// Start the session
		log.Println("🎯 Starting NotMDE ETW Trace Session...")
		err := StartETWTraceSession()
		if err != nil {
			log.Printf("❌ Failed to start trace session: %v", err)
			// If start failed, double-check if session actually exists
			CheckExistingETWSession()
			return
		}

		log.Println("✅ NotMDE trace session started successfully!")
		log.Println("🔗 External tools can now connect to session 'NotMDE'")
		log.Println("💡 Select this menu item again to stop the session")
		isTraceSessionActive = true
	} else {
		// Stop the session
		log.Println("🛑 Stopping NotMDE ETW trace session...")

		var err error
		if traceHandle != 0 {
			// Try normal stop first (with handle)
			err = StopETWTraceSession()
		} else {
			// Fallback to stop by name if no handle
			log.Println("🔧 No session handle - attempting stop by name...")
			err = StopETWTraceSessionByName()
		}

		if err != nil {
			log.Printf("❌ Error stopping trace session: %v", err)
			log.Println("🔧 Attempting cleanup by name...")
			// Try one more time by name
			cleanupErr := StopETWTraceSessionByName()
			if cleanupErr != nil {
				log.Printf("❌ Cleanup also failed: %v", cleanupErr)
			}
		} else {
			log.Println("✅ NotMDE trace session stopped successfully")
		}
		isTraceSessionActive = false
	}
}

// GetETWTraceMenuInfo returns the current menu title and description based on session state
func GetETWTraceMenuInfo() (string, string) {
	if isTraceSessionActive {
		return "NotMDE ETW Trace Monitor (ACTIVE)", "Stop ETW trace session 'NotMDE'"
	}
	return "NotMDE ETW Trace Monitor", "Start ETW trace session 'NotMDE'"
}

// StopETWTraceSessionByName stops the NotMDE trace session using session name (for cleanup)
func StopETWTraceSessionByName() error {
	log.Println("🛑 Stopping NotMDE ETW trace session by name...")

	sessionName := syscall.StringToUTF16Ptr("NotMDE")
	propsSize := uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{})) + uint32(len("NotMDE")+1)*2
	propsPtr := make([]byte, propsSize)
	props := (*EVENT_TRACE_PROPERTIES)(unsafe.Pointer(&propsPtr[0]))
	props.Wnode.BufferSize = propsSize
	props.LoggerNameOffset = uint32(unsafe.Sizeof(EVENT_TRACE_PROPERTIES{}))

	ret, _, err := procStopTraceW.Call(
		0, // Use 0 for handle when stopping by name
		uintptr(unsafe.Pointer(sessionName)),
		uintptr(unsafe.Pointer(props)),
	)

	if ret != 0 {
		return fmt.Errorf("failed to stop ETW trace session by name: 0x%x, %v", ret, err)
	}

	log.Printf("✅ NotMDE trace session stopped by name")
	log.Printf("📊 Final Session Statistics:")
	log.Printf("   - Buffers Used: %d", props.NumberOfBuffers)
	log.Printf("   - Free Buffers: %d", props.FreeBuffers)
	log.Printf("   - Events Lost: %d", props.EventsLost)
	log.Printf("   - Buffers Written: %d", props.BuffersWritten)

	traceHandle = 0
	isTraceSessionActive = false
	return nil
}
