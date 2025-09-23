package cmd

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
	"log"
	"syscall"
	"time"
	"unsafe"
)

var CodeIntegrityProviderGuid = GUID{0x4ee76bd8, 0x3cf4, 0x44a0, [8]byte{0xa0, 0xac, 0x39, 0x37, 0x64, 0x3e, 0x37, 0xa3}}

// FILETIME represents a Windows FILETIME structure
type FILETIME struct {
	DwLowDateTime  uint32
	DwHighDateTime uint32
}

// timeToFiletime converts Go time to Windows FILETIME
func timeToFiletime(t time.Time) FILETIME {
	ft := t.UnixNano()/100 + 116444736000000000 // Convert to Windows epoch
	return FILETIME{
		DwLowDateTime:  uint32(ft & 0xFFFFFFFF),
		DwHighDateTime: uint32(ft >> 32),
	}
}

// generateRandomHash generates a random hash of specified size
func generateRandomHash(size int) []byte {
	hash := make([]byte, size)
	rand.Read(hash)
	return hash
}

// WriteCodeIntegrityRevokedDriverEvent emits event 3023 (CiRevokedDriverNotLoaded)
func WriteCodeIntegrityRevokedDriverEvent() {
	log.Println("Emitting CodeIntegrity CiRevokedDriverNotLoaded event (3023)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&CodeIntegrityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register CodeIntegrity provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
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

	fileName := "C:\\Windows\\System32\\ImInYourLogsNow_driver.sys"
	processName := "svchost.exe"

	LogRevokedDriverEvent(regHandle, 3023, fileName, processName, 0x12345678, 8)
}

// WriteCodeIntegrityRevokedImageEvent emits event 3036 (CiRevokedImageNotLoaded)
func WriteCodeIntegrityRevokedImageEvent() {
	log.Println("Emitting CodeIntegrity CiRevokedImageNotLoaded event (3036)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&CodeIntegrityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register CodeIntegrity provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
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

	fileName := "C:\\Program Files\\ImInYourLogsNow\\malware.exe"
	processName := "explorer.exe"

	LogRevokedDriverEvent(regHandle, 3036, fileName, processName, 0x87654321, 6)
}

// LogRevokedDriverEvent logs events 3023 and 3036 (both use same template)
func LogRevokedDriverEvent(regHandle syscall.Handle, eventId uint16, fileName, processName string, secureRequired uint32, requestedSigningLevel uint8) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 2    // Warning
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000 // Default keyword

	// Convert to UTF-16 and get proper lengths
	fileNameUTF16 := syscall.StringToUTF16(fileName)
	processNameUTF16 := syscall.StringToUTF16(processName)

	fileNameLength := uint16(len(fileNameUTF16))
	processNameLength := uint16(len(processNameUTF16))

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileNameLength))), Size: uint32(unsafe.Sizeof(fileNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileNameUTF16[0]))), Size: uint32(len(fileNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&secureRequired))), Size: uint32(unsafe.Sizeof(secureRequired))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&requestedSigningLevel))), Size: uint32(unsafe.Sizeof(requestedSigningLevel))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameLength))), Size: uint32(unsafe.Sizeof(processNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameUTF16[0]))), Size: uint32(len(processNameUTF16) * 2)},
	}

	log.Printf("fileName: %s\n", fileName)
	log.Printf("processName: %s\n", processName)
	log.Printf("secureRequired: 0x%x\n", secureRequired)
	log.Printf("requestedSigningLevel: %d\n", requestedSigningLevel)

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write CodeIntegrity event %d: %s", eventId, GetWindowsErrorDescription(uint32(status)))
		return
	} else {
		log.Printf("CodeIntegrity Event %d written successfully.", eventId)
	}
}

// WriteCodeIntegrityPolicyFailureEvent emits event 3076 (DeviceGuard policy failure audit)
func WriteCodeIntegrityPolicyFailureEvent() {
	log.Println("Emitting CodeIntegrity DeviceGuard policy failure audit event (3076)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&CodeIntegrityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register CodeIntegrity provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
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

	fileName := "C:\\Program Files\\ImInYourLogsNow\\suspicious.exe"
	processName := "lsass.exe"
	policyName := "DefaultPolicy"
	policyId := "{A244370E-44C9-4C06-B551-F6016E563076}"

	LogPolicyFailureEvent(regHandle, 3076, fileName, processName, policyName, policyId, false)
}

// WriteCodeIntegrityPolicyFailureBlockEvent emits event 3077 (DeviceGuard policy failure)
func WriteCodeIntegrityPolicyFailureBlockEvent() {
	log.Println("Emitting CodeIntegrity DeviceGuard policy failure event (3077)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&CodeIntegrityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register CodeIntegrity provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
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

	fileName := "C:\\ImInYourLogsNow\\blocked_malware.exe"
	processName := "MpCmdRun.exe"
	policyName := "EnforcementPolicy"
	policyId := "{A244370E-44C9-4C06-B551-F6016E563077}"

	LogPolicyFailureEvent(regHandle, 3077, fileName, processName, policyName, policyId, true)
}

// LogPolicyFailureEvent logs events 3076 and 3077 (both use same template)
func LogPolicyFailureEvent(regHandle syscall.Handle, eventId uint16, fileName, processName, policyName, policyId string, userWriteable bool) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 2    // Warning
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000

	// Convert to UTF-16 and get proper lengths
	fileNameUTF16 := syscall.StringToUTF16(fileName)
	processNameUTF16 := syscall.StringToUTF16(processName)
	policyNameUTF16 := syscall.StringToUTF16(policyName)
	policyIdUTF16 := syscall.StringToUTF16(policyId)

	// Generate sample data
	fileNameLength := uint16(len(fileNameUTF16))
	processNameLength := uint16(len(processNameUTF16))
	requestedSigningLevel := uint8(8)
	validatedSigningLevel := uint8(0)
	status := uint32(0xC0000428) // STATUS_INVALID_IMAGE_HASH

	// Generate hashes
	sha1Hash := sha1.Sum([]byte(fileName))
	sha256Hash := sha256.Sum256([]byte(fileName))
	sha1FlatHash := sha1.Sum([]byte(fileName + "_flat"))
	sha256FlatHash := sha256.Sum256([]byte(fileName + "_flat"))

	sha1HashSize := uint32(len(sha1Hash))
	sha256HashSize := uint32(len(sha256Hash))
	sha1FlatHashSize := uint32(len(sha1FlatHash))
	sha256FlatHashSize := uint32(len(sha256FlatHash))

	usn := uint64(12345678)
	siSigningScenario := uint32(1)

	policyNameLength := uint16(len(policyNameUTF16))
	policyIdLength := uint16(len(policyIdUTF16))

	policyHash := generateRandomHash(32)
	policyHashSize := uint32(len(policyHash))

	originalFileName := "original_" + fileName
	originalFileNameUTF16 := syscall.StringToUTF16(originalFileName)
	originalFileNameLength := uint16(len(originalFileNameUTF16))

	internalName := "internal_name.exe"
	internalNameUTF16 := syscall.StringToUTF16(internalName)
	internalNameLength := uint16(len(internalNameUTF16))

	fileDescription := "Suspicious executable file"
	fileDescriptionUTF16 := syscall.StringToUTF16(fileDescription)
	fileDescriptionLength := uint16(len(fileDescriptionUTF16))

	productName := "Malware Product"
	productNameUTF16 := syscall.StringToUTF16(productName)
	productNameLength := uint16(len(productNameUTF16))

	fileVersion := "1.0.0.0"

	var policyGUID GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&policyGUID)))

	packageFamilyName := ""
	packageFamilyNameUTF16 := syscall.StringToUTF16(packageFamilyName)
	packageFamilyNameLength := uint16(len(packageFamilyNameUTF16))

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileNameLength))), Size: uint32(unsafe.Sizeof(fileNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileNameUTF16[0]))), Size: uint32(len(fileNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameLength))), Size: uint32(unsafe.Sizeof(processNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameUTF16[0]))), Size: uint32(len(processNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&requestedSigningLevel))), Size: uint32(unsafe.Sizeof(requestedSigningLevel))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&validatedSigningLevel))), Size: uint32(unsafe.Sizeof(validatedSigningLevel))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&status))), Size: uint32(unsafe.Sizeof(status))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha1HashSize))), Size: uint32(unsafe.Sizeof(sha1HashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha1Hash[0]))), Size: sha1HashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha256HashSize))), Size: uint32(unsafe.Sizeof(sha256HashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha256Hash[0]))), Size: sha256HashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha1FlatHashSize))), Size: uint32(unsafe.Sizeof(sha1FlatHashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha1FlatHash[0]))), Size: sha1FlatHashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha256FlatHashSize))), Size: uint32(unsafe.Sizeof(sha256FlatHashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha256FlatHash[0]))), Size: sha256FlatHashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&usn))), Size: uint32(unsafe.Sizeof(usn))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&siSigningScenario))), Size: uint32(unsafe.Sizeof(siSigningScenario))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameLength))), Size: uint32(unsafe.Sizeof(policyNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameUTF16[0]))), Size: uint32(len(policyNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyIdLength))), Size: uint32(unsafe.Sizeof(policyIdLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyIdUTF16[0]))), Size: uint32(len(policyIdUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyHashSize))), Size: uint32(unsafe.Sizeof(policyHashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyHash[0]))), Size: policyHashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&originalFileNameLength))), Size: uint32(unsafe.Sizeof(originalFileNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&originalFileNameUTF16[0]))), Size: uint32(len(originalFileNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&internalNameLength))), Size: uint32(unsafe.Sizeof(internalNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&internalNameUTF16[0]))), Size: uint32(len(internalNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileDescriptionLength))), Size: uint32(unsafe.Sizeof(fileDescriptionLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileDescriptionUTF16[0]))), Size: uint32(len(fileDescriptionUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&productNameLength))), Size: uint32(unsafe.Sizeof(productNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&productNameUTF16[0]))), Size: uint32(len(productNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringBytePtr(fileVersion)))), Size: uint32(len(fileVersion) + 1)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyGUID))), Size: uint32(unsafe.Sizeof(policyGUID))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&userWriteable))), Size: uint32(unsafe.Sizeof(userWriteable))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&packageFamilyNameLength))), Size: uint32(unsafe.Sizeof(packageFamilyNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&packageFamilyNameUTF16[0]))), Size: uint32(len(packageFamilyNameUTF16) * 2)},
	}

	log.Printf("fileName: %s", fileName)
	log.Printf("processName: %s", processName)
	log.Printf("policyName: %s", policyName)
	log.Printf("status: 0x%x", status)

	statusResult, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if statusResult != 0 {
		log.Printf("Failed to write CodeIntegrity event %d: %s", eventId, GetWindowsErrorDescription(uint32(statusResult)))
		return
	} else {
		log.Printf("CodeIntegrity Event %d written successfully.", eventId)
	}
}

// WriteInfiniteRandomCodeIntegrityEvents emits random CodeIntegrity events continuously
func WriteInfiniteRandomCodeIntegrityEvents() {
	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&CodeIntegrityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register CodeIntegrity provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0
	eventIds := []uint16{3023, 3036, 3076, 3077}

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
		case 3023, 3036:
			fileName := fmt.Sprintf("C:\\Windows\\System32\\ImInYourLogsNow_driver_%d.sys", count)
			processName := "svchost.exe"
			success = LogRevokedDriverEventQuiet(regHandle, eventId, fileName, processName, 0x12345678, 8)
		case 3076, 3077:
			fileName := fmt.Sprintf("C:\\Program Files\\App_%d\\ImInYourLogsNow.exe", count)
			processName := "ntoskrnl.exe"
			policyName := "DefaultPolicy"
			policyId := fmt.Sprintf("{A244370E-44C9-4C06-B551-F6016E56%04d}", count)
			success = LogPolicyFailureEventQuiet(regHandle, eventId, fileName, processName, policyName, policyId, count%2 == 0)

		}

		UpdateProviderStats("CodeIntegrity", success)
		count++
	}
}

// Quiet versions for TUI mode (no verbose logging)

// LogRevokedDriverEventQuiet is a quiet version of LogRevokedDriverEvent for TUI mode
func LogRevokedDriverEventQuiet(regHandle syscall.Handle, eventId uint16, fileName, processName string, secureRequired uint32, requestedSigningLevel uint8) bool {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16
	eventDescriptor.Level = 2
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000

	// Convert to UTF-16 and get proper lengths
	fileNameUTF16 := syscall.StringToUTF16(fileName)
	processNameUTF16 := syscall.StringToUTF16(processName)

	fileNameLength := uint16(len(fileNameUTF16))
	processNameLength := uint16(len(processNameUTF16))

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileNameLength))), Size: uint32(unsafe.Sizeof(fileNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileNameUTF16[0]))), Size: uint32(len(fileNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&secureRequired))), Size: uint32(unsafe.Sizeof(secureRequired))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&requestedSigningLevel))), Size: uint32(unsafe.Sizeof(requestedSigningLevel))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameLength))), Size: uint32(unsafe.Sizeof(processNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameUTF16[0]))), Size: uint32(len(processNameUTF16) * 2)},
	}

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	return status == 0
}

// LogPolicyFailureEventQuiet is a quiet version of LogPolicyFailureEvent for TUI mode
func LogPolicyFailureEventQuiet(regHandle syscall.Handle, eventId uint16, fileName, processName, policyName, policyId string, userWriteable bool) bool {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16
	eventDescriptor.Level = 2
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000000000000

	// Convert to UTF-16 and get proper lengths
	fileNameUTF16 := syscall.StringToUTF16(fileName)
	processNameUTF16 := syscall.StringToUTF16(processName)
	policyNameUTF16 := syscall.StringToUTF16(policyName)
	policyIdUTF16 := syscall.StringToUTF16(policyId)

	fileNameLength := uint16(len(fileNameUTF16))
	processNameLength := uint16(len(processNameUTF16))
	requestedSigningLevel := uint8(8)
	validatedSigningLevel := uint8(0)
	status := uint32(0xC0000428)

	sha1Hash := sha1.Sum([]byte(fileName))
	sha256Hash := sha256.Sum256([]byte(fileName))
	sha1FlatHash := sha1.Sum([]byte(fileName + "_flat"))
	sha256FlatHash := sha256.Sum256([]byte(fileName + "_flat"))

	sha1HashSize := uint32(len(sha1Hash))
	sha256HashSize := uint32(len(sha256Hash))
	sha1FlatHashSize := uint32(len(sha1FlatHash))
	sha256FlatHashSize := uint32(len(sha256FlatHash))

	usn := uint64(12345678)
	siSigningScenario := uint32(1)

	policyNameLength := uint16(len(policyNameUTF16))
	policyIdLength := uint16(len(policyIdUTF16))

	policyHash := generateRandomHash(32)
	policyHashSize := uint32(len(policyHash))

	originalFileName := "original_" + fileName
	originalFileNameUTF16 := syscall.StringToUTF16(originalFileName)
	originalFileNameLength := uint16(len(originalFileNameUTF16))

	internalName := "internal_name.exe"
	internalNameUTF16 := syscall.StringToUTF16(internalName)
	internalNameLength := uint16(len(internalNameUTF16))

	fileDescription := "Suspicious executable file"
	fileDescriptionUTF16 := syscall.StringToUTF16(fileDescription)
	fileDescriptionLength := uint16(len(fileDescriptionUTF16))

	productName := "ImInYourLogsNow Malware Product"
	productNameUTF16 := syscall.StringToUTF16(productName)
	productNameLength := uint16(len(productNameUTF16))

	fileVersion := "1.0.0.0"

	var policyGUID GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&policyGUID)))

	packageFamilyName := ""
	packageFamilyNameUTF16 := syscall.StringToUTF16(packageFamilyName)
	packageFamilyNameLength := uint16(len(packageFamilyNameUTF16))

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileNameLength))), Size: uint32(unsafe.Sizeof(fileNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileNameUTF16[0]))), Size: uint32(len(fileNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameLength))), Size: uint32(unsafe.Sizeof(processNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameUTF16[0]))), Size: uint32(len(processNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&requestedSigningLevel))), Size: uint32(unsafe.Sizeof(requestedSigningLevel))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&validatedSigningLevel))), Size: uint32(unsafe.Sizeof(validatedSigningLevel))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&status))), Size: uint32(unsafe.Sizeof(status))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha1HashSize))), Size: uint32(unsafe.Sizeof(sha1HashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha1Hash[0]))), Size: sha1HashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha256HashSize))), Size: uint32(unsafe.Sizeof(sha256HashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha256Hash[0]))), Size: sha256HashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha1FlatHashSize))), Size: uint32(unsafe.Sizeof(sha1FlatHashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha1FlatHash[0]))), Size: sha1FlatHashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha256FlatHashSize))), Size: uint32(unsafe.Sizeof(sha256FlatHashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&sha256FlatHash[0]))), Size: sha256FlatHashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&usn))), Size: uint32(unsafe.Sizeof(usn))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&siSigningScenario))), Size: uint32(unsafe.Sizeof(siSigningScenario))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameLength))), Size: uint32(unsafe.Sizeof(policyNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyNameUTF16[0]))), Size: uint32(len(policyNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyIdLength))), Size: uint32(unsafe.Sizeof(policyIdLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyIdUTF16[0]))), Size: uint32(len(policyIdUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyHashSize))), Size: uint32(unsafe.Sizeof(policyHashSize))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyHash[0]))), Size: policyHashSize},
		{Ptr: uint64(uintptr(unsafe.Pointer(&originalFileNameLength))), Size: uint32(unsafe.Sizeof(originalFileNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&originalFileNameUTF16[0]))), Size: uint32(len(originalFileNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&internalNameLength))), Size: uint32(unsafe.Sizeof(internalNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&internalNameUTF16[0]))), Size: uint32(len(internalNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileDescriptionLength))), Size: uint32(unsafe.Sizeof(fileDescriptionLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&fileDescriptionUTF16[0]))), Size: uint32(len(fileDescriptionUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&productNameLength))), Size: uint32(unsafe.Sizeof(productNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&productNameUTF16[0]))), Size: uint32(len(productNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringBytePtr(fileVersion)))), Size: uint32(len(fileVersion) + 1)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&policyGUID))), Size: uint32(unsafe.Sizeof(policyGUID))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&userWriteable))), Size: uint32(unsafe.Sizeof(userWriteable))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&packageFamilyNameLength))), Size: uint32(unsafe.Sizeof(packageFamilyNameLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&packageFamilyNameUTF16[0]))), Size: uint32(len(packageFamilyNameUTF16) * 2)},
	}

	statusResult, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	return statusResult == 0
}
