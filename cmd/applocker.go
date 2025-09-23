package cmd

import (
	"crypto/sha256"
	"fmt"
	"log"
	"syscall"
	"unsafe"
)

var AppLockerProviderGuid = GUID{0xcbda4dbf, 0x8d5d, 0x4f69, [8]byte{0x95, 0x78, 0xbe, 0x14, 0xaa, 0x54, 0x0d, 0x22}}

// WriteAppLockerProcessAuditEvent emits event 8003 (AppLocker Process Audit)
func WriteAppLockerProcessAuditEvent() {
	log.Println("Emitting AppLocker Process Audit event (8003)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&AppLockerProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register AppLocker provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}
	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	filePath := "C:\\Program Files\\ImInYourLogsNow\\suspicious.exe"
	fullFilePath := "C:\\Program Files\\ImInYourLogsNow\\suspicious.exe"
	LogAppLockerEvent(regHandle, 8003, filePath, fullFilePath)
}

// WriteAppLockerProcessBlockEvent emits event 8004 (AppLocker Process Block)
func WriteAppLockerProcessBlockEvent() {
	log.Println("Emitting AppLocker Process Block event (8004)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&AppLockerProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register AppLocker provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}
	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	filePath := "C:\\Temp\\ImInYourLogsNow_blocked.exe"
	fullFilePath := "C:\\Temp\\ImInYourLogsNow_blocked.exe"
	LogAppLockerEvent(regHandle, 8004, filePath, fullFilePath)
}

// WriteAppLockerScriptAuditEvent emits event 8006 (AppLocker Script Audit)
func WriteAppLockerScriptAuditEvent() {
	log.Println("Emitting AppLocker Script Audit event (8006)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&AppLockerProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register AppLocker provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}
	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	filePath := "C:\\Scripts\\ImInYourLogsNow.ps1"
	fullFilePath := "C:\\Scripts\\ImInYourLogsNow.ps1"
	LogAppLockerEvent(regHandle, 8006, filePath, fullFilePath)
}

// WriteAppLockerScriptBlockEvent emits event 8007 (AppLocker Script Block)
func WriteAppLockerScriptBlockEvent() {
	log.Println("Emitting AppLocker Script Block event (8007)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&AppLockerProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register AppLocker provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}
	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	filePath := "C:\\Scripts\\ImInYourLogsNow_blocked.ps1"
	fullFilePath := filePath

	LogAppLockerEvent(regHandle, 8007, filePath, fullFilePath)
}

// WriteAppLockerAppxProcessAuditEvent emits event 8021 (AppLocker Appx Process Audit)
func WriteAppLockerAppxProcessAuditEvent() {
	log.Println("Emitting AppLocker Appx Process Audit event (8021)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&AppLockerProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register AppLocker provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}
	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	packageName := "TestApp.ImInYourLogsNow_1.0.0.0_x64__test123"
	fqbn := "ImInYourLogsNow Appx Binary"

	LogAppLockerAppxEvent(regHandle, 8021, packageName, fqbn)
}

// WriteAppLockerAppxProcessBlockEvent emits event 8022 (AppLocker Appx Process Block)
func WriteAppLockerAppxProcessBlockEvent() {
	log.Println("Emitting AppLocker Appx Process Block event (8022)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&AppLockerProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register AppLocker provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}
	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	packageName := "SuspiciousApp.Blocked_2.0.0.0_x64__block456"
	fqbn := "Blocked Appx Binary"

	LogAppLockerAppxEvent(regHandle, 8022, packageName, fqbn)
}

// WriteAppLockerAppxScriptAuditEvent emits event 8024 (AppLocker Appx Script Audit)
func WriteAppLockerAppxScriptAuditEvent() {
	log.Println("Emitting AppLocker Appx Script Audit event (8024)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&AppLockerProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register AppLocker provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}
	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	packageName := "ScriptApp.Scripts_1.5.0.0_neutral__script789"
	fqbn := "ImInYourLogsNow Script Binary"

	LogAppLockerAppxEvent(regHandle, 8024, packageName, fqbn)
}

// WriteAppLockerAppxScriptBlockEvent emits event 8025 (AppLocker Appx Script Block)
func WriteAppLockerAppxScriptBlockEvent() {
	log.Println("Emitting AppLocker Appx Script Block event (8025)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&AppLockerProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register AppLocker provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}
	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	packageName := "MaliciousScript.Malware_3.0.0.0_x86__malware012"
	fqbn := "Blocked Script Binary"

	LogAppLockerAppxEvent(regHandle, 8025, packageName, fqbn)
}

// LogAppLockerEvent logs AppLocker events (8003, 8004, 8006, 8007)
func LogAppLockerEvent(regHandle syscall.Handle, eventId uint16, filePath, fullFilePath string) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 2    // Warning
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000 // Default keyword

	// Policy information
	policyName := "Default Domain Policy"
	policyNameUTF16 := syscall.StringToUTF16(policyName)
	policyNameLength := uint16(len(policyNameUTF16)) // Character count

	// Rule information
	var ruleId GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&ruleId)))

	ruleName := "ImInYourLogsNow AppLocker Rule"
	ruleNameUTF16 := syscall.StringToUTF16(ruleName)
	ruleNameLength := uint16(len(ruleNameUTF16)) // Character count

	ruleSddl := "D:(A;;FX;;;S-1-1-0)"
	ruleSddlUTF16 := syscall.StringToUTF16(ruleSddl)
	ruleSddlLength := uint16(len(ruleSddlUTF16)) // Character count

	// Target user SID (Everyone: S-1-1-0) - Manual construction
	// S-1-1-0 = {0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	targetUserSid := []byte{0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}

	targetProcessId := uint32(1234)

	// File path information
	filePathUTF16 := syscall.StringToUTF16(filePath)
	filePathLength := uint16(len(filePathUTF16)) // Character count

	// File hash
	fileHash := sha256.Sum256([]byte(filePath))
	fileHashLength := uint16(len(fileHash)) // Hash byte count

	// FQBN (Fully Qualified Binary Name)
	fqbn := "ImInYourLogsNow Binary"
	fqbnUTF16 := syscall.StringToUTF16(fqbn)
	fqbnLength := uint16(len(fqbnUTF16)) // Character count

	targetLogonId := uint64(0x12345678)

	// Full file path
	fullFilePathUTF16 := syscall.StringToUTF16(fullFilePath)
	fullFilePathLength := uint16(len(fullFilePathUTF16)) // Character count

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameLength))), Size: uint32(unsafe.Sizeof(policyNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameUTF16[0]))), Size: uint32(len(policyNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleId))), Size: uint32(unsafe.Sizeof(ruleId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleNameLength))), Size: uint32(unsafe.Sizeof(ruleNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleNameUTF16[0]))), Size: uint32(len(ruleNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleSddlLength))), Size: uint32(unsafe.Sizeof(ruleSddlLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleSddlUTF16[0]))), Size: uint32(len(ruleSddlUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetUserSid[0]))), Size: uint32(len(targetUserSid))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetProcessId))), Size: uint32(unsafe.Sizeof(targetProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&filePathLength))), Size: uint32(unsafe.Sizeof(filePathLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&filePathUTF16[0]))), Size: uint32(len(filePathUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileHashLength))), Size: uint32(unsafe.Sizeof(fileHashLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileHash[0]))), Size: uint32(fileHashLength)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fqbnLength))), Size: uint32(unsafe.Sizeof(fqbnLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fqbnUTF16[0]))), Size: uint32(len(fqbnUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetLogonId))), Size: uint32(unsafe.Sizeof(targetLogonId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fullFilePathLength))), Size: uint32(unsafe.Sizeof(fullFilePathLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fullFilePathUTF16[0]))), Size: uint32(len(fullFilePathUTF16) * 2)},
	}

	log.Printf("policyName: %s", policyName)
	log.Printf("ruleName: %s", ruleName)
	log.Printf("filePath: %s", filePath)
	log.Printf("targetProcessId: %d", targetProcessId)
	log.Printf("fileHashLength: %d bytes", fileHashLength)

	statusResult, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if statusResult != 0 {
		log.Printf("Failed to write AppLocker event %d: %s", eventId, GetWindowsErrorDescription(uint32(statusResult)))
		return
	} else {
		log.Printf("AppLocker Event %d written successfully.", eventId)
	}
}

// LogAppLockerAppxEvent logs AppLocker Appx events (8021, 8022, 8024, 8025) with task_08020Args template
func LogAppLockerAppxEvent(regHandle syscall.Handle, eventId uint16, packageName, fqbn string) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 2    // Warning
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000 // Default keyword

	// Policy information
	policyName := "Default Domain Policy"
	policyNameUTF16 := syscall.StringToUTF16(policyName)
	policyNameLength := uint16(len(policyNameUTF16)) // Character count

	// Rule information
	var ruleId GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&ruleId)))

	ruleName := "ImInYourLogsNow Appx Rule"
	ruleNameUTF16 := syscall.StringToUTF16(ruleName)
	ruleNameLength := uint16(len(ruleNameUTF16)) // Character count

	ruleSddl := "D:(A;;FX;;;S-1-1-0)"
	ruleSddlUTF16 := syscall.StringToUTF16(ruleSddl)
	ruleSddlLength := uint16(len(ruleSddlUTF16)) // Character count

	// Target user SID (Everyone: S-1-1-0) - Manual construction
	targetUserSid := []byte{0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}

	targetProcessId := uint32(5678)

	// Package information (replaces file path in standard AppLocker events)
	packageUTF16 := syscall.StringToUTF16(packageName)
	packageLength := uint16(len(packageUTF16)) // Character count

	// FQBN (Fully Qualified Binary Name)
	fqbnUTF16 := syscall.StringToUTF16(fqbn)
	fqbnLength := uint16(len(fqbnUTF16)) // Character count

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameLength))), Size: uint32(unsafe.Sizeof(policyNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameUTF16[0]))), Size: uint32(len(policyNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleId))), Size: uint32(unsafe.Sizeof(ruleId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleNameLength))), Size: uint32(unsafe.Sizeof(ruleNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleNameUTF16[0]))), Size: uint32(len(ruleNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleSddlLength))), Size: uint32(unsafe.Sizeof(ruleSddlLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleSddlUTF16[0]))), Size: uint32(len(ruleSddlUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetUserSid[0]))), Size: uint32(len(targetUserSid))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetProcessId))), Size: uint32(unsafe.Sizeof(targetProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&packageLength))), Size: uint32(unsafe.Sizeof(packageLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&packageUTF16[0]))), Size: uint32(len(packageUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fqbnLength))), Size: uint32(unsafe.Sizeof(fqbnLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fqbnUTF16[0]))), Size: uint32(len(fqbnUTF16) * 2)},
	}

	log.Printf("policyName: %s", policyName)
	log.Printf("ruleName: %s", ruleName)
	log.Printf("packageName: %s", packageName)
	log.Printf("fqbn: %s", fqbn)
	log.Printf("targetProcessId: %d", targetProcessId)

	statusResult, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if statusResult != 0 {
		log.Printf("Failed to write AppLocker Appx event %d: %s", eventId, GetWindowsErrorDescription(uint32(statusResult)))
		return
	} else {
		log.Printf("AppLocker Appx Event %d written successfully.", eventId)
	}
}

// WriteInfiniteRandomAppLockerEvents emits random AppLocker events continuously
func WriteInfiniteRandomAppLockerEvents() {
	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&AppLockerProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register AppLocker provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0
	eventIds := []uint16{8003, 8004, 8006, 8007, 8021, 8022, 8024, 8025}

	for {
		if IsEscapePressed() {
			break
		}

		activityId := GetNextGuid()
		procEventActivityId.Call(3, uintptr(unsafe.Pointer(activityId)))

		// Randomly select an event ID
		eventId := eventIds[count%len(eventIds)]

		var success bool
		switch eventId {
		case 8003, 8004:
			filePath := fmt.Sprintf("C:\\Program Files\\App_%d\\ImInYourLogsNow.exe", count)
			fullFilePath := filePath
			success = LogAppLockerEventQuiet(regHandle, eventId, filePath, fullFilePath)
		case 8006, 8007:
			filePath := fmt.Sprintf("C:\\Scripts\\ImInYourLogsNow_%d.ps1", count)
			fullFilePath := filePath
			success = LogAppLockerEventQuiet(regHandle, eventId, filePath, fullFilePath)
		case 8021, 8022:
			packageName := fmt.Sprintf("ProcessApp.Test_%d.0.0.0_x64__proc%04d", count, count)
			fqbn := fmt.Sprintf("ImInYourLogsNow Appx Process %d", count)
			success = LogAppLockerAppxEventQuiet(regHandle, eventId, packageName, fqbn)
		case 8024, 8025:
			packageName := fmt.Sprintf("ScriptApp.Test_%d.0.0.0_neutral__scr%04d", count, count)
			fqbn := fmt.Sprintf("ImInYourLogsNow Appx Script %d", count)
			success = LogAppLockerAppxEventQuiet(regHandle, eventId, packageName, fqbn)
		}

		UpdateProviderStats("AppLocker", success)
		count++
	}
}

// LogAppLockerEventQuiet is a quiet version of LogAppLockerEvent for TUI mode
func LogAppLockerEventQuiet(regHandle syscall.Handle, eventId uint16, filePath, fullFilePath string) bool {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16
	eventDescriptor.Level = 2
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000

	// Policy information
	policyName := "Default Domain Policy"
	policyNameUTF16 := syscall.StringToUTF16(policyName)
	policyNameLength := uint16(len(policyNameUTF16)) // Character count

	// Rule information
	var ruleId GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&ruleId)))

	ruleName := "ImInYourLogsNow AppLocker Rule"
	ruleNameUTF16 := syscall.StringToUTF16(ruleName)
	ruleNameLength := uint16(len(ruleNameUTF16)) // Character count

	ruleSddl := "D:(A;;FX;;;S-1-1-0)"
	ruleSddlUTF16 := syscall.StringToUTF16(ruleSddl)
	ruleSddlLength := uint16(len(ruleSddlUTF16)) // Character count

	// Target user SID (Everyone: S-1-1-0) - Manual construction
	targetUserSid := []byte{0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}

	targetProcessId := uint32(1234)

	// File path information
	filePathUTF16 := syscall.StringToUTF16(filePath)
	filePathLength := uint16(len(filePathUTF16)) // Character count

	// File hash
	fileHash := sha256.Sum256([]byte(filePath))
	fileHashLength := uint16(len(fileHash)) // Hash byte count

	// FQBN (Fully Qualified Binary Name)
	fqbn := "ImInYourLogsNow Binary"
	fqbnUTF16 := syscall.StringToUTF16(fqbn)
	fqbnLength := uint16(len(fqbnUTF16)) // Character count

	targetLogonId := uint64(0x12345678)

	// Full file path
	fullFilePathUTF16 := syscall.StringToUTF16(fullFilePath)
	fullFilePathLength := uint16(len(fullFilePathUTF16)) // Character count

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameLength))), Size: uint32(unsafe.Sizeof(policyNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameUTF16[0]))), Size: uint32(len(policyNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleId))), Size: uint32(unsafe.Sizeof(ruleId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleNameLength))), Size: uint32(unsafe.Sizeof(ruleNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleNameUTF16[0]))), Size: uint32(len(ruleNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleSddlLength))), Size: uint32(unsafe.Sizeof(ruleSddlLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleSddlUTF16[0]))), Size: uint32(len(ruleSddlUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetUserSid[0]))), Size: uint32(len(targetUserSid))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetProcessId))), Size: uint32(unsafe.Sizeof(targetProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&filePathLength))), Size: uint32(unsafe.Sizeof(filePathLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&filePathUTF16[0]))), Size: uint32(len(filePathUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileHashLength))), Size: uint32(unsafe.Sizeof(fileHashLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileHash[0]))), Size: uint32(fileHashLength)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fqbnLength))), Size: uint32(unsafe.Sizeof(fqbnLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fqbnUTF16[0]))), Size: uint32(len(fqbnUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetLogonId))), Size: uint32(unsafe.Sizeof(targetLogonId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fullFilePathLength))), Size: uint32(unsafe.Sizeof(fullFilePathLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fullFilePathUTF16[0]))), Size: uint32(len(fullFilePathUTF16) * 2)},
	}

	statusResult, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	return statusResult == 0
}

// LogAppLockerAppxEventQuiet is a quiet version of LogAppLockerAppxEvent for TUI mode
func LogAppLockerAppxEventQuiet(regHandle syscall.Handle, eventId uint16, packageName, fqbn string) bool {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16
	eventDescriptor.Level = 2
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000

	// Policy information
	policyName := "Default Domain Policy"
	policyNameUTF16 := syscall.StringToUTF16(policyName)
	policyNameLength := uint16(len(policyNameUTF16)) // Character count

	// Rule information
	var ruleId GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&ruleId)))

	ruleName := "ImInYourLogsNow Appx Rule"
	ruleNameUTF16 := syscall.StringToUTF16(ruleName)
	ruleNameLength := uint16(len(ruleNameUTF16)) // Character count

	ruleSddl := "D:(A;;FX;;;S-1-1-0)"
	ruleSddlUTF16 := syscall.StringToUTF16(ruleSddl)
	ruleSddlLength := uint16(len(ruleSddlUTF16)) // Character count

	// Target user SID (Everyone: S-1-1-0) - Manual construction
	targetUserSid := []byte{0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}

	targetProcessId := uint32(5678)

	// Package information
	packageUTF16 := syscall.StringToUTF16(packageName)
	packageLength := uint16(len(packageUTF16)) // Character count

	// FQBN (Fully Qualified Binary Name)
	fqbnUTF16 := syscall.StringToUTF16(fqbn)
	fqbnLength := uint16(len(fqbnUTF16)) // Character count

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameLength))), Size: uint32(unsafe.Sizeof(policyNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameUTF16[0]))), Size: uint32(len(policyNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleId))), Size: uint32(unsafe.Sizeof(ruleId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleNameLength))), Size: uint32(unsafe.Sizeof(ruleNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleNameUTF16[0]))), Size: uint32(len(ruleNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleSddlLength))), Size: uint32(unsafe.Sizeof(ruleSddlLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&ruleSddlUTF16[0]))), Size: uint32(len(ruleSddlUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetUserSid[0]))), Size: uint32(len(targetUserSid))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetProcessId))), Size: uint32(unsafe.Sizeof(targetProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&packageLength))), Size: uint32(unsafe.Sizeof(packageLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&packageUTF16[0]))), Size: uint32(len(packageUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fqbnLength))), Size: uint32(unsafe.Sizeof(fqbnLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fqbnUTF16[0]))), Size: uint32(len(fqbnUTF16) * 2)},
	}

	statusResult, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	return statusResult == 0
}
