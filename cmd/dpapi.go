package cmd

import (
	"encoding/binary"
	"fmt"
	"log"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// parseGUID is a quick helper to parse a string of the form
// "{a110d38c-ad18-4912-9f6c-e884a4bae796}" into a [16]byte
// in the standard Windows memory layout (little-endian for Data1,2,3).
func parseGUID(s string) ([16]byte, error) {
	s = strings.Trim(s, "{}")
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		return [16]byte{}, fmt.Errorf("GUID string %q not in expected format (8-4-4-4-12)", s)
	}

	data1, err := strconv.ParseUint(parts[0], 16, 32)
	if err != nil {
		return [16]byte{}, err
	}
	data2, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return [16]byte{}, err
	}
	data3, err := strconv.ParseUint(parts[2], 16, 16)
	if err != nil {
		return [16]byte{}, err
	}

	// Next part: 2 bytes in hex
	data4part1, err := strconv.ParseUint(parts[3], 16, 16)
	if err != nil {
		return [16]byte{}, err
	}
	// Last part: 6 bytes in hex
	data4part2, err := strconv.ParseUint(parts[4], 16, 48)
	if err != nil {
		return [16]byte{}, err
	}

	var g GUID
	// Fill Data1..Data3 as little-endian
	binary.LittleEndian.PutUint32((*[4]byte)(unsafe.Pointer(&g.Data1))[:], uint32(data1))
	binary.LittleEndian.PutUint16((*[2]byte)(unsafe.Pointer(&g.Data2))[:], uint16(data2))
	binary.LittleEndian.PutUint16((*[2]byte)(unsafe.Pointer(&g.Data3))[:], uint16(data3))

	// data4part1 => 2 bytes; data4part2 => 6 bytes
	b2 := make([]byte, 2)
	binary.BigEndian.PutUint16(b2, uint16(data4part1))
	b6 := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		b6[i] = byte(data4part2 & 0xFF)
		data4part2 >>= 8
	}
	copy(g.Data4[:2], b2)
	copy(g.Data4[2:], b6)

	return *(*[16]byte)(unsafe.Pointer(&g)), nil
}

func WriteDPAPIEvent() {
	// The Microsoft-Windows-Crypto-DPAPI provider:
	dpapiProviderGUID := GUID{
		Data1: 0x89FE8F40,
		Data2: 0xCDCE,
		Data3: 0x464E,
		Data4: [8]byte{0x82, 0x17, 0x15, 0xEF, 0x97, 0xD4, 0xC7, 0xC3},
	}

	var regHandle syscall.Handle

	hr, _, _ := procEventRegister.Call(
		uintptr(unsafe.Pointer(&dpapiProviderGUID)),
		0,
		0,
		uintptr(unsafe.Pointer(&regHandle)),
	)
	if hr != 0 {
		log.Printf("Failed to register DPAPI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(hr)), hr)
		return
	}

	log.Printf("Emitting DPAPI events for accessing private key properties and private key data")

	// According to your reference event, we want:
	// TaskName: DPAPIDefInformationTaskMessage -> Task=1
	// Keywords: 2305843009213694016 decimal -> 0x2000000000000040 hex
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 16385
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // as shown in your reference
	eventDescriptor.Level = 4    // = Information or Verbose, depends on manifest
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 1                     // so the manifest resolves to DPAPIDefInformationTaskMessage
	eventDescriptor.Keyword = 0x2000000000000040 // matches the reference event

	// Values to log (use your real values as needed):
	operationType := "SPCryptUnprotect"
	dataDescription1 := "Private Key Properties"
	masterKeyStr := "{a110d38c-ad18-4912-9f6c-e884a4bae796}"
	flags := uint32(1)
	protectionFlags := uint32(4)
	returnValue := uint32(0)
	callerProcessStartKey := uint64(2251799813704456)
	callerProcessID := uint32(os.Getpid())
	callerProcessCreationTime := uint64(133845414887248369)
	plainTextDataSize1 := uint32(50)

	// Convert strings to UTF-16
	operationTypeUTF16, _ := syscall.UTF16FromString(operationType)
	dataDescription1UTF16, _ := syscall.UTF16FromString(dataDescription1)
	// Convert GUID to raw 16 bytes
	masterKeyGUIDBytes, err := parseGUID(masterKeyStr)
	if err != nil {
		log.Printf("parseGUID failed: %v", err)
		return
	}

	// Build numeric fields as little-endian buffers
	flagsBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(flagsBuf, flags)
	protectionFlagsBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(protectionFlagsBuf, protectionFlags)
	returnValueBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(returnValueBuf, returnValue)
	startKeyBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(startKeyBuf, callerProcessStartKey)
	pidBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(pidBuf, callerProcessID)
	creationTimeBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(creationTimeBuf, callerProcessCreationTime)
	plainTextSizeBuf1 := make([]byte, 4)
	binary.LittleEndian.PutUint32(plainTextSizeBuf1, plainTextDataSize1)

	// The manifest order is:
	// 1) OperationType (STRINGW)
	// 2) DataDescription (STRINGW)
	// 3) MasterKeyGUID (GUID)
	// 4) Flags (UINT32)
	// 5) ProtectionFlags (UINT32)
	// 6) ReturnValue (UINT32)
	// 7) CallerProcessStartKey (UINT64)
	// 8) CallerProcessID (UINT32)
	// 9) CallerProcessCreationTime (UINT64)
	// 10) PlainTextDataSize (UINT32)
	eventData1 := []EventDataDescriptor{
		// 1) OperationType
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&operationTypeUTF16[0]))),
			Size: uint32(len(operationTypeUTF16) * 2),
		},
		// 2) DataDescription
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&dataDescription1UTF16[0]))),
			Size: uint32(len(dataDescription1UTF16) * 2),
		},
		// 3) MasterKeyGUID
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&masterKeyGUIDBytes[0]))),
			Size: 16,
		},
		// 4) Flags
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&flagsBuf[0]))),
			Size: 4,
		},
		// 5) ProtectionFlags
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&protectionFlagsBuf[0]))),
			Size: 4,
		},
		// 6) ReturnValue
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&returnValueBuf[0]))),
			Size: 4,
		},
		// 7) CallerProcessStartKey
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&startKeyBuf[0]))),
			Size: 8,
		},
		// 8) CallerProcessID
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&pidBuf[0]))),
			Size: 4,
		},
		// 9) CallerProcessCreationTime
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&creationTimeBuf[0]))),
			Size: 8,
		},
		// 10) PlainTextDataSize
		{
			Ptr:  uint64(uintptr(unsafe.Pointer(&plainTextSizeBuf1[0]))),
			Size: 4,
		},
	}

	// Write the first event
	status, _, _ := procEventWrite.Call(
		uintptr(regHandle),
		uintptr(unsafe.Pointer(&eventDescriptor)),
		uintptr(len(eventData1)),
		uintptr(unsafe.Pointer(&eventData1[0])),
	)
	if status != 0 {
		log.Printf("Failed to write DPAPI event 1: %s", GetWindowsErrorDescription(uint32(status)))
		return
	}

	// Second event (just using "Private Key" as DataDescription, size=795, etc.)
	dataDescription2 := "Private Key"
	dataDescription2UTF16, _ := syscall.UTF16FromString(dataDescription2)
	plainTextDataSize2 := uint32(795)
	plainTextSizeBuf2 := make([]byte, 4)
	binary.LittleEndian.PutUint32(plainTextSizeBuf2, plainTextDataSize2)

	eventData2 := []EventDataDescriptor{
		{ // 1) OperationType
			Ptr:  uint64(uintptr(unsafe.Pointer(&operationTypeUTF16[0]))),
			Size: uint32(len(operationTypeUTF16) * 2),
		},
		{ // 2) DataDescription
			Ptr:  uint64(uintptr(unsafe.Pointer(&dataDescription2UTF16[0]))),
			Size: uint32(len(dataDescription2UTF16) * 2),
		},
		{ // 3) MasterKeyGUID
			Ptr:  uint64(uintptr(unsafe.Pointer(&masterKeyGUIDBytes[0]))),
			Size: 16,
		},
		{ // 4) Flags
			Ptr:  uint64(uintptr(unsafe.Pointer(&flagsBuf[0]))),
			Size: 4,
		},
		{ // 5) ProtectionFlags
			Ptr:  uint64(uintptr(unsafe.Pointer(&protectionFlagsBuf[0]))),
			Size: 4,
		},
		{ // 6) ReturnValue
			Ptr:  uint64(uintptr(unsafe.Pointer(&returnValueBuf[0]))),
			Size: 4,
		},
		{ // 7) CallerProcessStartKey
			Ptr:  uint64(uintptr(unsafe.Pointer(&startKeyBuf[0]))),
			Size: 8,
		},
		{ // 8) CallerProcessID
			Ptr:  uint64(uintptr(unsafe.Pointer(&pidBuf[0]))),
			Size: 4,
		},
		{ // 9) CallerProcessCreationTime
			Ptr:  uint64(uintptr(unsafe.Pointer(&creationTimeBuf[0]))),
			Size: 8,
		},
		{ // 10) PlainTextDataSize
			Ptr:  uint64(uintptr(unsafe.Pointer(&plainTextSizeBuf2[0]))),
			Size: 4,
		},
	}

	// Write the second event
	status, _, _ = procEventWrite.Call(
		uintptr(regHandle),
		uintptr(unsafe.Pointer(&eventDescriptor)),
		uintptr(len(eventData2)),
		uintptr(unsafe.Pointer(&eventData2[0])),
	)
	if status != 0 {
		log.Printf("Failed to write DPAPI event 2: %s", GetWindowsErrorDescription(uint32(status)))
		return
	}

	// Unregister
	procEventUnregister.Call(uintptr(regHandle))
}

// WriteSpamDPAPIEvent generates multiple DPAPI events
func WriteSpamDPAPIEvent() {
	log.Println("Emitting multiple DPAPI events...")

	// The Microsoft-Windows-Crypto-DPAPI provider:
	dpapiProviderGUID := GUID{
		Data1: 0x89FE8F40,
		Data2: 0xCDCE,
		Data3: 0x464E,
		Data4: [8]byte{0x82, 0x17, 0x15, 0xEF, 0x97, 0xD4, 0xC7, 0xC3},
	}

	var regHandle syscall.Handle

	hr, _, _ := procEventRegister.Call(
		uintptr(unsafe.Pointer(&dpapiProviderGUID)),
		0,
		0,
		uintptr(unsafe.Pointer(&regHandle)),
	)
	if hr != 0 {
		log.Printf("Failed to register DPAPI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(hr)), hr)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	// Generate 501 random DPAPI events
	for i := 0; i < 501; i++ {
		// Create random GUID for master key
		var masterKeyGUID GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&masterKeyGUID)))
		if hr != 0 {
			continue
		}

		// Random operation types
		operationTypes := []string{"SPCryptUnprotect", "SPCryptProtect", "SPCryptUnprotectMemory", "SPCryptProtectMemory"}
		operationType := operationTypes[rand.Intn(len(operationTypes))]

		// Random data descriptions
		dataDescriptions := []string{
			"Private Key Properties", "Private Key", "Certificate", "Password",
			"Credential", "Secret", "Token", "Key Material", "Encrypted Data",
			"Master Key", "Session Key", "Encryption Key", "Decryption Key",
		}
		dataDescription := dataDescriptions[rand.Intn(len(dataDescriptions))]

		// Random values
		flags := uint32(rand.Intn(10) + 1)
		protectionFlags := uint32(rand.Intn(10) + 1)
		returnValue := uint32(rand.Intn(2)) // 0 or 1
		callerProcessStartKey := uint64(rand.Int63())
		callerProcessID := uint32(os.Getpid())
		callerProcessCreationTime := uint64(rand.Int63())
		plainTextDataSize := uint32(rand.Intn(1000) + 50)

		// Convert strings to UTF-16
		operationTypeUTF16, _ := syscall.UTF16FromString(operationType)
		dataDescriptionUTF16, _ := syscall.UTF16FromString(dataDescription)

		// Convert GUID to raw 16 bytes
		masterKeyGUIDBytes := *(*[16]byte)(unsafe.Pointer(&masterKeyGUID))

		// Build numeric fields as little-endian buffers
		flagsBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(flagsBuf, flags)
		protectionFlagsBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(protectionFlagsBuf, protectionFlags)
		returnValueBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(returnValueBuf, returnValue)
		startKeyBuf := make([]byte, 8)
		binary.LittleEndian.PutUint64(startKeyBuf, callerProcessStartKey)
		pidBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(pidBuf, callerProcessID)
		creationTimeBuf := make([]byte, 8)
		binary.LittleEndian.PutUint64(creationTimeBuf, callerProcessCreationTime)
		plainTextSizeBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(plainTextSizeBuf, plainTextDataSize)

		// Event descriptor
		var eventDescriptor EventDescriptor
		eventDescriptor.Id = 16385
		eventDescriptor.Version = 0
		eventDescriptor.Channel = 16
		eventDescriptor.Level = 4
		eventDescriptor.Opcode = 0
		eventDescriptor.Task = 1
		eventDescriptor.Keyword = 0x2000000000000040

		// Event data
		eventData := []EventDataDescriptor{
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&operationTypeUTF16[0]))),
				Size: uint32(len(operationTypeUTF16) * 2),
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&dataDescriptionUTF16[0]))),
				Size: uint32(len(dataDescriptionUTF16) * 2),
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&masterKeyGUIDBytes[0]))),
				Size: 16,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&flagsBuf[0]))),
				Size: 4,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&protectionFlagsBuf[0]))),
				Size: 4,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&returnValueBuf[0]))),
				Size: 4,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&startKeyBuf[0]))),
				Size: 8,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&pidBuf[0]))),
				Size: 4,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&creationTimeBuf[0]))),
				Size: 8,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&plainTextSizeBuf[0]))),
				Size: 4,
			},
		}

		// Write the event
		status, _, _ := procEventWrite.Call(
			uintptr(regHandle),
			uintptr(unsafe.Pointer(&eventDescriptor)),
			uintptr(len(eventData)),
			uintptr(unsafe.Pointer(&eventData[0])),
		)
		if status != 0 {
			log.Printf("Failed to write DPAPI spam event %d: %s", i, GetWindowsErrorDescription(uint32(status)))
		} else {
			log.Printf("DPAPI spam event %d written successfully", i)
		}
	}
}

// WriteInfiniteDPAPIEvent generates DPAPI events continuously until stopped
func WriteInfiniteDPAPIEvent() {
	var regHandle syscall.Handle

	// The Microsoft-Windows-Crypto-DPAPI provider:
	dpapiProviderGUID := GUID{
		Data1: 0x89FE8F40,
		Data2: 0xCDCE,
		Data3: 0x464E,
		Data4: [8]byte{0x82, 0x17, 0x15, 0xEF, 0x97, 0xD4, 0xC7, 0xC3},
	}

	hr, _, _ := procEventRegister.Call(
		uintptr(unsafe.Pointer(&dpapiProviderGUID)),
		0,
		0,
		uintptr(unsafe.Pointer(&regHandle)),
	)
	if hr != 0 {
		log.Printf("Failed to register DPAPI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(hr)), hr)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0
	for {
		if IsEscapePressed() {
			break
		}

		// Create random GUID for master key
		var masterKeyGUID GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&masterKeyGUID)))
		if hr != 0 {
			// Don't break, just skip this iteration
			continue
		}

		// Random operation types
		operationTypes := []string{"SPCryptUnprotect", "SPCryptProtect", "SPCryptUnprotectMemory", "SPCryptProtectMemory"}
		operationType := operationTypes[rand.Intn(len(operationTypes))]

		// Random data descriptions
		dataDescriptions := []string{
			"Private Key Properties", "Private Key", "Certificate", "Password",
			"Credential", "Secret", "Token", "Key Material", "Encrypted Data",
			"Master Key", "Session Key", "Encryption Key", "Decryption Key",
		}
		dataDescription := dataDescriptions[rand.Intn(len(dataDescriptions))]

		// Random values
		flags := uint32(rand.Intn(10) + 1)
		protectionFlags := uint32(rand.Intn(10) + 1)
		returnValue := uint32(rand.Intn(2)) // 0 or 1
		callerProcessStartKey := uint64(rand.Int63())
		callerProcessID := uint32(os.Getpid())
		callerProcessCreationTime := uint64(rand.Int63())
		plainTextDataSize := uint32(rand.Intn(1000) + 50)

		// Convert strings to UTF-16
		operationTypeUTF16, _ := syscall.UTF16FromString(operationType)
		dataDescriptionUTF16, _ := syscall.UTF16FromString(dataDescription)

		// Convert GUID to raw 16 bytes
		masterKeyGUIDBytes := *(*[16]byte)(unsafe.Pointer(&masterKeyGUID))

		// Build numeric fields as little-endian buffers
		flagsBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(flagsBuf, flags)
		protectionFlagsBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(protectionFlagsBuf, protectionFlags)
		returnValueBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(returnValueBuf, returnValue)
		startKeyBuf := make([]byte, 8)
		binary.LittleEndian.PutUint64(startKeyBuf, callerProcessStartKey)
		pidBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(pidBuf, callerProcessID)
		creationTimeBuf := make([]byte, 8)
		binary.LittleEndian.PutUint64(creationTimeBuf, callerProcessCreationTime)
		plainTextSizeBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(plainTextSizeBuf, plainTextDataSize)

		// Event descriptor
		var eventDescriptor EventDescriptor
		eventDescriptor.Id = 16385
		eventDescriptor.Version = 0
		eventDescriptor.Channel = 16
		eventDescriptor.Level = 4
		eventDescriptor.Opcode = 0
		eventDescriptor.Task = 1
		eventDescriptor.Keyword = 0x2000000000000040

		// Event data
		eventData := []EventDataDescriptor{
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&operationTypeUTF16[0]))),
				Size: uint32(len(operationTypeUTF16) * 2),
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&dataDescriptionUTF16[0]))),
				Size: uint32(len(dataDescriptionUTF16) * 2),
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&masterKeyGUIDBytes[0]))),
				Size: 16,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&flagsBuf[0]))),
				Size: 4,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&protectionFlagsBuf[0]))),
				Size: 4,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&returnValueBuf[0]))),
				Size: 4,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&startKeyBuf[0]))),
				Size: 8,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&pidBuf[0]))),
				Size: 4,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&creationTimeBuf[0]))),
				Size: 8,
			},
			{
				Ptr:  uint64(uintptr(unsafe.Pointer(&plainTextSizeBuf[0]))),
				Size: 4,
			},
		}

		// Write the event
		status, _, _ := procEventWrite.Call(
			uintptr(regHandle),
			uintptr(unsafe.Pointer(&eventDescriptor)),
			uintptr(len(eventData)),
			uintptr(unsafe.Pointer(&eventData[0])),
		)

		success := status == 0
		UpdateProviderStats("DPAPI-Crypto", success)

		count++
	}
}
