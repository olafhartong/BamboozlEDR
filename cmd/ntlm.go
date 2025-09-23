package cmd

import (
	"fmt"
	"log"
	"syscall"
	"unsafe"
)

var NTLMProviderGuid = GUID{0xac43300d, 0x5fcc, 0x4800, [8]byte{0x8e, 0x99, 0x1b, 0xd3, 0xf8, 0x5f, 0x03, 0x20}}

// WriteNTLMBlockingEvent emits event 8001 (NTLM Blocking)
func WriteNTLMBlockingEvent() {
	log.Println("Emitting NTLM Blocking event (8001)...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&NTLMProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register NTLM provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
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

	targetName := "DC01.ImInYourLogsNow.local"
	userName := "suspicious_user"
	domainName := "IMINYOURLOGSNOW"
	processName := "lsass.exe"
	clientUserName := "blocked_client"
	clientDomainName := "WORKGROUP"
	mechanismOID := "1.3.6.1.4.1.311.2.2.10"

	LogNTLMBlockingEvent(regHandle, 8001, targetName, userName, domainName, processName, clientUserName, clientDomainName, mechanismOID)
}

// LogNTLMBlockingEvent logs NTLM blocking event 8001 with BlockingNTLMArgs template
func LogNTLMBlockingEvent(regHandle syscall.Handle, eventId uint16, targetName, userName, domainName, processName, clientUserName, clientDomainName, mechanismOID string) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 0 // System channel
	eventDescriptor.Level = 4   // Information level
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x4000000000000000 // Different keyword for NTLM

	// Convert strings to UTF-16
	targetNameUTF16 := syscall.StringToUTF16(targetName)
	userNameUTF16 := syscall.StringToUTF16(userName)
	domainNameUTF16 := syscall.StringToUTF16(domainName)
	processNameUTF16 := syscall.StringToUTF16(processName)
	clientUserNameUTF16 := syscall.StringToUTF16(clientUserName)
	clientDomainNameUTF16 := syscall.StringToUTF16(clientDomainName)
	mechanismOIDUTF16 := syscall.StringToUTF16(mechanismOID)

	// Generate sample data
	callerPID := uint32(1234)

	// Generate client LUID as uint64 instead of byte array
	clientLUID := uint64(0x123456789ABCDEF0)

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetNameUTF16[0]))), Size: uint32(len(targetNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&userNameUTF16[0]))), Size: uint32(len(userNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&domainNameUTF16[0]))), Size: uint32(len(domainNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&callerPID))), Size: uint32(unsafe.Sizeof(callerPID))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameUTF16[0]))), Size: uint32(len(processNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientLUID))), Size: uint32(unsafe.Sizeof(clientLUID))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientUserNameUTF16[0]))), Size: uint32(len(clientUserNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientDomainNameUTF16[0]))), Size: uint32(len(clientDomainNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&mechanismOIDUTF16[0]))), Size: uint32(len(mechanismOIDUTF16) * 2)},
	}

	log.Printf("targetName: %s", targetName)
	log.Printf("userName: %s", userName)
	log.Printf("domainName: %s", domainName)
	log.Printf("callerPID: %d", callerPID)
	log.Printf("processName: %s", processName)
	log.Printf("clientLUID: 0x%X", clientLUID)
	log.Printf("clientUserName: %s", clientUserName)
	log.Printf("clientDomainName: %s", clientDomainName)
	log.Printf("mechanismOID: %s", mechanismOID)

	statusResult, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if statusResult != 0 {
		log.Printf("Failed to write NTLM event %d: %s", eventId, GetWindowsErrorDescription(uint32(statusResult)))
		return
	} else {
		log.Printf("NTLM Event %d written successfully.", eventId)
	}
}

// WriteInfiniteRandomNTLMEvents emits random NTLM events continuously
func WriteInfiniteRandomNTLMEvents() {
	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&NTLMProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register NTLM provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0

	for {
		if IsEscapePressed() {
			break
		}

		activityId := GetNextGuid()
		procEventActivityId.Call(3, uintptr(unsafe.Pointer(activityId)))

		// NTLM blocking event data
		targetName := fmt.Sprintf("DC%02d.ImInYourLogsNow.local", (count%5)+1)
		userName := fmt.Sprintf("blocked_user_%d", count)
		domainName := "IMINYOURLOGSNOW"
		processName := "lsass.exe"
		clientUserName := fmt.Sprintf("client_user_%d", count)
		clientDomainName := "WORKGROUP"
		mechanismOID := "1.3.6.1.4.1.311.2.2.10"

		success := LogNTLMBlockingEventQuiet(regHandle, 8001, targetName, userName, domainName, processName, clientUserName, clientDomainName, mechanismOID)

		UpdateProviderStats("NTLM", success)
		count++
	}
}

// LogNTLMBlockingEventQuiet is a quiet version of LogNTLMBlockingEvent for TUI mode
func LogNTLMBlockingEventQuiet(regHandle syscall.Handle, eventId uint16, targetName, userName, domainName, processName, clientUserName, clientDomainName, mechanismOID string) bool {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = eventId
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 0 // System channel
	eventDescriptor.Level = 4   // Information level
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x4000000000000000 // Different keyword for NTLM

	// Convert strings to UTF-16
	targetNameUTF16 := syscall.StringToUTF16(targetName)
	userNameUTF16 := syscall.StringToUTF16(userName)
	domainNameUTF16 := syscall.StringToUTF16(domainName)
	processNameUTF16 := syscall.StringToUTF16(processName)
	clientUserNameUTF16 := syscall.StringToUTF16(clientUserName)
	clientDomainNameUTF16 := syscall.StringToUTF16(clientDomainName)
	mechanismOIDUTF16 := syscall.StringToUTF16(mechanismOID)

	// Generate sample data
	callerPID := uint32(1234)

	// Generate client LUID as uint64 instead of byte array
	clientLUID := uint64(0x123456789ABCDEF0)

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&targetNameUTF16[0]))), Size: uint32(len(targetNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&userNameUTF16[0]))), Size: uint32(len(userNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&domainNameUTF16[0]))), Size: uint32(len(domainNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&callerPID))), Size: uint32(unsafe.Sizeof(callerPID))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processNameUTF16[0]))), Size: uint32(len(processNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientLUID))), Size: uint32(unsafe.Sizeof(clientLUID))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientUserNameUTF16[0]))), Size: uint32(len(clientUserNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientDomainNameUTF16[0]))), Size: uint32(len(clientDomainNameUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&mechanismOIDUTF16[0]))), Size: uint32(len(mechanismOIDUTF16) * 2)},
	}

	statusResult, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	return statusResult == 0
}
