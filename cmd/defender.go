package cmd

import (
	"fmt"
	"log"
	"math/rand"
	"syscall"
	"unsafe"
)

var DefenderProviderGuid = GUID{0x11cd958a, 0xc507, 0x4ef3, [8]byte{0xb3, 0xf2, 0x5f, 0xd9, 0xdf, 0xbd, 0x2c, 0x78}}

func WriteDefenderEnabledEvent() {
	fmt.Println("Emitting Windows Defender enabled event...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&DefenderProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register Windows Defender provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	productName := "Microsoft Defender Antivirus"
	productVersion := "4.18.25050.5"

	LogDefenderEvent(regHandle, 5000, productName, productVersion, 0)

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteDefenderDisabledEvent() {
	fmt.Println("Emitting Windows Defender disabled event...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&DefenderProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register Windows Defender provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	productName := "Microsoft Defender Antivirus"
	productVersion := "4.18.25050.5"

	LogDefenderEvent(regHandle, 5001, productName, productVersion, 0)

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteSpamDefenderEvent() {
	log.Println("Emitting Windows Defender spam events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&DefenderProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register Windows Defender provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	for i := 0; i < 25; i++ {
		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d", hr)
			return
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		productName := "Microsoft Defender Antivirus"
		productVersion := randomDefenderVersion()

		// Randomly choose between enabled (5000) and disabled (5001)
		eventId := uint16(5000)
		if rand.Intn(2) == 1 {
			eventId = 5001
		}

		LogDefenderEvent(regHandle, eventId, productName, productVersion, i)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteInfiniteSpamDefenderEvent() {
	log.Println("Starting infinite Windows Defender events... Press ESC to stop")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&DefenderProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register Windows Defender provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0
	for {
		if IsEscapePressed() {
			log.Printf("Escape pressed. Sent %d Defender events.", count)
			break
		}

		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d, continuing...", hr)
			continue
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		productName := "Microsoft Defender Antivirus"
		productVersion := randomDefenderVersion()

		eventId := uint16(5000)
		if rand.Intn(2) == 1 {
			eventId = 5001
		}

		LogDefenderEvent(regHandle, eventId, productName, productVersion, count)

		count++
		if count%100 == 0 {
			log.Printf("Sent %d Defender events...", count)
		}
	}
}

func WriteDefenderMalwareDetectedEvent() {
	fmt.Println("Emitting Windows Defender malware detection and action events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&DefenderProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register Windows Defender provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	// Common event data for both 1116 and 1117
	productName := "Microsoft Defender Antivirus"
	productVersion := "4.18.25050.5"
	detectionID := "{E57D0E02-8A5A-4FE7-AA82-3A8E6D626603}"
	detectionTime := "2025-07-04T15:10:22.529Z"
	unused := ""
	unused2 := ""
	threatID := "2147767611"
	threatName := "VirTool:MSIL/SharpKatz.A"
	severityID := "5"
	severityName := "Severe"
	categoryID := "34"
	categoryName := "Tool"
	fwLink := "https://go.microsoft.com/fwlink/?linkid=37020&name=VirTool:MSIL/SharpKatz.A&threatid=2147767611&enterprise=0"
	sourceID := "3"
	sourceName := "Real-Time Protection"
	processName := "C:\\Program Files\\WindowsApps\\Com.RaycastTechnologiesLtd.Raycast.Production_0.25.1.0_x64__yw58zcv7bpp5a\\Raycast\\backend\\node.exe"
	detectionUser := "AzureAD\\JustinCredible"
	unused3 := ""
	path := "file:_C:\\Users\\JustinCredible\\Downloads\\Unconfirmed 311824.crdownload"
	originID := "1"
	originName := "Local machine"
	executionID := "1"
	executionName := "Suspended"
	typeID := "0"
	typeName := "Concrete"
	preExecutionStatus := "0"
	unused4 := ""
	errorCode := "0x00000000"
	errorDescription := "The operation completed successfully."
	unused5 := ""
	postCleanStatus := "0"
	additionalActionsID := "0"
	additionalActionsString := "No additional actions required"
	unused6 := ""
	securityIntelligenceVersion := "AV: 1.431.348.0, AS: 1.431.348.0, NIS: 1.431.348.0"
	engineVersion := "AM: 1.1.25050.6, NIS: 1.1.25050.6"

	// Event 1116 - Malware Detected
	statusCode1116 := "1"
	statusDescription1116 := ""
	state1116 := "1"
	actionID1116 := "9"
	actionName1116 := "Not Applicable"
	remediationUser1116 := ""

	fmt.Println("Emitting Event ID 1116 - Malware Detected...")
	LogDefenderMalwareDetectedEvent1116(regHandle, productName, productVersion, detectionID, detectionTime, unused, unused2, threatID, threatName, severityID, severityName, categoryID, categoryName, fwLink, statusCode1116, statusDescription1116, state1116, sourceID, sourceName, processName, detectionUser, unused3, path, originID, originName, executionID, executionName, typeID, typeName, preExecutionStatus, actionID1116, actionName1116, unused4, errorCode, errorDescription, unused5, postCleanStatus, additionalActionsID, additionalActionsString, remediationUser1116, unused6, securityIntelligenceVersion, engineVersion)

	// Event 1117 - Action Taken (Quarantine)
	statusCode1117 := "4"
	statusDescription1117 := ""
	state1117 := "2"
	actionID1117 := "2"
	actionName1117 := "Quarantine"
	remediationUser1117 := "NT AUTHORITY\\SYSTEM"

	fmt.Println("Emitting Event ID 1117 - Action Taken...")
	LogDefenderMalwareDetectedEvent1117(regHandle, productName, productVersion, detectionID, detectionTime, unused, unused2, threatID, threatName, severityID, severityName, categoryID, categoryName, fwLink, statusCode1117, statusDescription1117, state1117, sourceID, sourceName, processName, detectionUser, unused3, path, originID, originName, executionID, executionName, typeID, typeName, preExecutionStatus, actionID1117, actionName1117, unused4, errorCode, errorDescription, unused5, postCleanStatus, additionalActionsID, additionalActionsString, remediationUser1117, unused6, securityIntelligenceVersion, engineVersion)

	procEventUnregister.Call(uintptr(regHandle))
}

func LogDefenderEvent(regHandle syscall.Handle, eventId uint16, productName, productVersion string, iteration int) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 4    // Informational
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000 // Based on sample: 9223372036854775808

	eventData := []EventDataDescriptor{
		// ProductName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(productName)))), Size: uint32((len(productName) + 1) * 2)},
		// ProductVersion (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(productVersion)))), Size: uint32((len(productVersion) + 1) * 2)},
	}

	eventTypeStr := "enabled"
	if eventId == 5001 {
		eventTypeStr = "disabled"
	}

	log.Printf("EventID: %d", eventId)
	log.Printf("ProductName: %s", productName)
	log.Printf("ProductVersion: %s", productVersion)
	log.Printf("Realtime protection %s", eventTypeStr)

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write Windows Defender event %d: %s", eventId, GetWindowsErrorDescription(uint32(status)))
		return
	} else {
		log.Printf("Windows Defender Event %d (Realtime protection %s) %d written successfully.", eventId, eventTypeStr, iteration)
	}
}

func LogDefenderMalwareDetectedEvent1116(regHandle syscall.Handle, productName, productVersion, detectionID, detectionTime, unused, unused2, threatID, threatName, severityID, severityName, categoryID, categoryName, fwLink, statusCode, statusDescription, state, sourceID, sourceName, processName, detectionUser, unused3, path, originID, originName, executionID, executionName, typeID, typeName, preExecutionStatus, actionID, actionName, unused4, errorCode, errorDescription, unused5, postCleanStatus, additionalActionsID, additionalActionsString, remediationUser, unused6, securityIntelligenceVersion, engineVersion string) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 1116
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 3    // Warning level (as per sample event)
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000

	// Create event data descriptors for all 40 fields as per manifest
	eventData := []EventDataDescriptor{
		// ProductName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(productName)))), Size: uint32((len(productName) + 1) * 2)},
		// ProductVersion (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(productVersion)))), Size: uint32((len(productVersion) + 1) * 2)},
		// DetectionID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(detectionID)))), Size: uint32((len(detectionID) + 1) * 2)},
		// DetectionTime (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(detectionTime)))), Size: uint32((len(detectionTime) + 1) * 2)},
		// Unused (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused)))), Size: uint32((len(unused) + 1) * 2)},
		// Unused2 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused2)))), Size: uint32((len(unused2) + 1) * 2)},
		// ThreatID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(threatID)))), Size: uint32((len(threatID) + 1) * 2)},
		// ThreatName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(threatName)))), Size: uint32((len(threatName) + 1) * 2)},
		// SeverityID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(severityID)))), Size: uint32((len(severityID) + 1) * 2)},
		// SeverityName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(severityName)))), Size: uint32((len(severityName) + 1) * 2)},
		// CategoryID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(categoryID)))), Size: uint32((len(categoryID) + 1) * 2)},
		// CategoryName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(categoryName)))), Size: uint32((len(categoryName) + 1) * 2)},
		// FWLink (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(fwLink)))), Size: uint32((len(fwLink) + 1) * 2)},
		// StatusCode (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(statusCode)))), Size: uint32((len(statusCode) + 1) * 2)},
		// StatusDescription (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(statusDescription)))), Size: uint32((len(statusDescription) + 1) * 2)},
		// State (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(state)))), Size: uint32((len(state) + 1) * 2)},
		// SourceID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(sourceID)))), Size: uint32((len(sourceID) + 1) * 2)},
		// SourceName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(sourceName)))), Size: uint32((len(sourceName) + 1) * 2)},
		// ProcessName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(processName)))), Size: uint32((len(processName) + 1) * 2)},
		// DetectionUser (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(detectionUser)))), Size: uint32((len(detectionUser) + 1) * 2)},
		// Unused3 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused3)))), Size: uint32((len(unused3) + 1) * 2)},
		// Path (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(path)))), Size: uint32((len(path) + 1) * 2)},
		// OriginID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(originID)))), Size: uint32((len(originID) + 1) * 2)},
		// OriginName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(originName)))), Size: uint32((len(originName) + 1) * 2)},
		// ExecutionID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(executionID)))), Size: uint32((len(executionID) + 1) * 2)},
		// ExecutionName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(executionName)))), Size: uint32((len(executionName) + 1) * 2)},
		// TypeID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(typeID)))), Size: uint32((len(typeID) + 1) * 2)},
		// TypeName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(typeName)))), Size: uint32((len(typeName) + 1) * 2)},
		// PreExecutionStatus (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(preExecutionStatus)))), Size: uint32((len(preExecutionStatus) + 1) * 2)},
		// ActionID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(actionID)))), Size: uint32((len(actionID) + 1) * 2)},
		// ActionName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(actionName)))), Size: uint32((len(actionName) + 1) * 2)},
		// Unused4 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused4)))), Size: uint32((len(unused4) + 1) * 2)},
		// ErrorCode (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(errorCode)))), Size: uint32((len(errorCode) + 1) * 2)},
		// ErrorDescription (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(errorDescription)))), Size: uint32((len(errorDescription) + 1) * 2)},
		// Unused5 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused5)))), Size: uint32((len(unused5) + 1) * 2)},
		// PostCleanStatus (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(postCleanStatus)))), Size: uint32((len(postCleanStatus) + 1) * 2)},
		// AdditionalActionsID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(additionalActionsID)))), Size: uint32((len(additionalActionsID) + 1) * 2)},
		// AdditionalActionsString (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(additionalActionsString)))), Size: uint32((len(additionalActionsString) + 1) * 2)},
		// RemediationUser (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(remediationUser)))), Size: uint32((len(remediationUser) + 1) * 2)},
		// Unused6 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused6)))), Size: uint32((len(unused6) + 1) * 2)},
		// SecurityintelligenceVersion (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(securityIntelligenceVersion)))), Size: uint32((len(securityIntelligenceVersion) + 1) * 2)},
		// EngineVersion (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(engineVersion)))), Size: uint32((len(engineVersion) + 1) * 2)},
	}

	log.Printf("EventID: 1116")
	log.Printf("ProductName: %s", productName)
	log.Printf("ProductVersion: %s", productVersion)
	log.Printf("ThreatName: %s", threatName)
	log.Printf("SeverityName: %s", severityName)
	log.Printf("DetectionUser: %s", detectionUser)
	log.Printf("Path: %s", path)

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write Windows Defender malware detection event 1116: %s", GetWindowsErrorDescription(uint32(status)))
		return
	} else {
		log.Printf("Windows Defender Event 1116 (Malware detected: %s) written successfully.", threatName)
	}
}

func LogDefenderMalwareDetectedEvent1117(regHandle syscall.Handle, productName, productVersion, detectionID, detectionTime, unused, unused2, threatID, threatName, severityID, severityName, categoryID, categoryName, fwLink, statusCode, statusDescription, state, sourceID, sourceName, processName, detectionUser, unused3, path, originID, originName, executionID, executionName, typeID, typeName, preExecutionStatus, actionID, actionName, unused4, errorCode, errorDescription, unused5, postCleanStatus, additionalActionsID, additionalActionsString, remediationUser, unused6, securityIntelligenceVersion, engineVersion string) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 1117
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 4    // Informational level (as per sample event)
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000

	// Create event data descriptors for all 40 fields as per manifest
	eventData := []EventDataDescriptor{
		// ProductName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(productName)))), Size: uint32((len(productName) + 1) * 2)},
		// ProductVersion (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(productVersion)))), Size: uint32((len(productVersion) + 1) * 2)},
		// DetectionID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(detectionID)))), Size: uint32((len(detectionID) + 1) * 2)},
		// DetectionTime (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(detectionTime)))), Size: uint32((len(detectionTime) + 1) * 2)},
		// Unused (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused)))), Size: uint32((len(unused) + 1) * 2)},
		// Unused2 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused2)))), Size: uint32((len(unused2) + 1) * 2)},
		// ThreatID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(threatID)))), Size: uint32((len(threatID) + 1) * 2)},
		// ThreatName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(threatName)))), Size: uint32((len(threatName) + 1) * 2)},
		// SeverityID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(severityID)))), Size: uint32((len(severityID) + 1) * 2)},
		// SeverityName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(severityName)))), Size: uint32((len(severityName) + 1) * 2)},
		// CategoryID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(categoryID)))), Size: uint32((len(categoryID) + 1) * 2)},
		// CategoryName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(categoryName)))), Size: uint32((len(categoryName) + 1) * 2)},
		// FWLink (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(fwLink)))), Size: uint32((len(fwLink) + 1) * 2)},
		// StatusCode (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(statusCode)))), Size: uint32((len(statusCode) + 1) * 2)},
		// StatusDescription (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(statusDescription)))), Size: uint32((len(statusDescription) + 1) * 2)},
		// State (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(state)))), Size: uint32((len(state) + 1) * 2)},
		// SourceID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(sourceID)))), Size: uint32((len(sourceID) + 1) * 2)},
		// SourceName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(sourceName)))), Size: uint32((len(sourceName) + 1) * 2)},
		// ProcessName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(processName)))), Size: uint32((len(processName) + 1) * 2)},
		// DetectionUser (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(detectionUser)))), Size: uint32((len(detectionUser) + 1) * 2)},
		// Unused3 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused3)))), Size: uint32((len(unused3) + 1) * 2)},
		// Path (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(path)))), Size: uint32((len(path) + 1) * 2)},
		// OriginID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(originID)))), Size: uint32((len(originID) + 1) * 2)},
		// OriginName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(originName)))), Size: uint32((len(originName) + 1) * 2)},
		// ExecutionID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(executionID)))), Size: uint32((len(executionID) + 1) * 2)},
		// ExecutionName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(executionName)))), Size: uint32((len(executionName) + 1) * 2)},
		// TypeID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(typeID)))), Size: uint32((len(typeID) + 1) * 2)},
		// TypeName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(typeName)))), Size: uint32((len(typeName) + 1) * 2)},
		// PreExecutionStatus (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(preExecutionStatus)))), Size: uint32((len(preExecutionStatus) + 1) * 2)},
		// ActionID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(actionID)))), Size: uint32((len(actionID) + 1) * 2)},
		// ActionName (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(actionName)))), Size: uint32((len(actionName) + 1) * 2)},
		// Unused4 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused4)))), Size: uint32((len(unused4) + 1) * 2)},
		// ErrorCode (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(errorCode)))), Size: uint32((len(errorCode) + 1) * 2)},
		// ErrorDescription (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(errorDescription)))), Size: uint32((len(errorDescription) + 1) * 2)},
		// Unused5 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused5)))), Size: uint32((len(unused5) + 1) * 2)},
		// PostCleanStatus (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(postCleanStatus)))), Size: uint32((len(postCleanStatus) + 1) * 2)},
		// AdditionalActionsID (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(additionalActionsID)))), Size: uint32((len(additionalActionsID) + 1) * 2)},
		// AdditionalActionsString (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(additionalActionsString)))), Size: uint32((len(additionalActionsString) + 1) * 2)},
		// RemediationUser (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(remediationUser)))), Size: uint32((len(remediationUser) + 1) * 2)},
		// Unused6 (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(unused6)))), Size: uint32((len(unused6) + 1) * 2)},
		// SecurityintelligenceVersion (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(securityIntelligenceVersion)))), Size: uint32((len(securityIntelligenceVersion) + 1) * 2)},
		// EngineVersion (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(engineVersion)))), Size: uint32((len(engineVersion) + 1) * 2)},
	}

	log.Printf("EventID: 1117")
	log.Printf("ProductName: %s", productName)
	log.Printf("ProductVersion: %s", productVersion)
	log.Printf("ThreatName: %s", threatName)
	log.Printf("ActionName: %s", actionName)
	log.Printf("DetectionUser: %s", detectionUser)
	log.Printf("Path: %s", path)

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write Windows Defender action event 1117: %s", GetWindowsErrorDescription(uint32(status)))
		return
	} else {
		log.Printf("Windows Defender Event 1117 (Action taken: %s) written successfully.", actionName)
	}
}

func randomDefenderVersion() string {
	versions := []string{
		"4.18.25050.5",
		"4.18.24090.8",
		"4.18.24070.6",
		"4.18.24060.7",
		"4.18.24050.9",
		"4.18.24040.3",
		"4.18.24030.4",
		"4.18.24020.2",
		"4.18.24010.12",
		"4.18.23120.8",
		"4.18.23110.3",
		"4.18.23100.6",
		"4.18.23090.14",
		"4.18.23080.9",
		"4.18.23070.7",
	}
	return versions[rand.Intn(len(versions))]
}
