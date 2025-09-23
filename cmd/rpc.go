package cmd

import (
	"encoding/hex"
	"fmt"
	"log"
	"syscall"
	"unsafe"
)

var RPCProviderGuid = GUID{0x6ad52b32, 0xd609, 0x4be9, [8]byte{0xae, 0x07, 0xce, 0x8d, 0xae, 0x93, 0x7e, 0x39}}

func WriteRPCFunctionTraceEvent() {
	fmt.Println("Emitting Microsoft-Windows-RPC function trace event...")

	// Log the provider GUID we're using
	log.Printf("Provider GUID: {%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
		RPCProviderGuid.Data1, RPCProviderGuid.Data2, RPCProviderGuid.Data3,
		RPCProviderGuid.Data4[0], RPCProviderGuid.Data4[1], RPCProviderGuid.Data4[2], RPCProviderGuid.Data4[3],
		RPCProviderGuid.Data4[4], RPCProviderGuid.Data4[5], RPCProviderGuid.Data4[6], RPCProviderGuid.Data4[7])

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&RPCProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register Microsoft-Windows-RPC provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	log.Printf("Successfully registered RPC provider with handle: %v", regHandle)

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}
	log.Printf("Created activity ID: %v", activityId)

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	// Event data based on samples
	interfaceUuid := GUID{0xff9fd3c4, 0x742e, 0x45e0, [8]byte{0x91, 0xdd, 0x2f, 0x5b, 0xc6, 0x32, 0xa1, 0xdf}}
	typeMgrUuid := GUID{0x00000000, 0x0000, 0x0000, [8]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}} // Null GUID
	flags := uint32(0x21)                                                                                    // 33 in decimal
	maxCalls := uint32(1234)                                                                                 // Max calls

	// Security descriptor binary data from sample
	sdHex := "01000480000000000000000000000000140000000200600004000000000314000000001001010000000000051200000000031800000000A00102000000000005200000002102000000031800000000A0010200000000000F020000000100000000031400000000A0010100000000000504000000"
	sdBytes, err := hex.DecodeString(sdHex)
	if err != nil {
		log.Printf("Failed to decode security descriptor hex: %v", err)
		return
	}
	sdSize := uint32(len(sdBytes))
	log.Printf("Security descriptor length: %d bytes", sdSize)
	log.Printf("Security descriptor hex: %s", hex.EncodeToString(sdBytes))

	fmt.Println("Emitting Event ID 14 - FunctionTrace...")
	LogRPCFunctionTraceEvent(regHandle, interfaceUuid, typeMgrUuid, flags, maxCalls, sdSize, sdBytes)

	procEventUnregister.Call(uintptr(regHandle))
}

func LogRPCFunctionTraceEvent(regHandle syscall.Handle, interfaceUuid GUID, typeMgrUuid GUID, flags uint32, maxCalls uint32, sdSize uint32, sd []byte) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 14
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 0 // Use default channel like sample
	eventDescriptor.Level = 4   // Informational level
	eventDescriptor.Opcode = 1  // Start opcode
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x4000000000000000 // 4611686018427387904 from sample

	// Create event data descriptors for all 6 fields as per manifest - simplified approach
	eventData := []EventDataDescriptor{
		// InterfaceUuid (win:GUID)
		{Ptr: uint64(uintptr(unsafe.Pointer(&interfaceUuid))), Size: 16},
		// TypeMgrUuid (win:GUID)
		{Ptr: uint64(uintptr(unsafe.Pointer(&typeMgrUuid))), Size: 16},
		// Flags (win:UInt32)
		{Ptr: uint64(uintptr(unsafe.Pointer(&flags))), Size: 4},
		// MaxCalls (win:UInt32)
		{Ptr: uint64(uintptr(unsafe.Pointer(&maxCalls))), Size: 4},
		// SDSize (win:UInt32)
		{Ptr: uint64(uintptr(unsafe.Pointer(&sdSize))), Size: 4},
		// SD (win:Binary)
		{Ptr: uint64(uintptr(unsafe.Pointer(&sd[0]))), Size: sdSize},
	}

	log.Printf("EventID: 14")
	log.Printf("EventDescriptor - ID: %d, Level: %d, Channel: %d, Opcode: %d, Keywords: 0x%X",
		eventDescriptor.Id, eventDescriptor.Level, eventDescriptor.Channel, eventDescriptor.Opcode, eventDescriptor.Keyword)
	log.Printf("InterfaceUuid: {%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
		interfaceUuid.Data1, interfaceUuid.Data2, interfaceUuid.Data3,
		interfaceUuid.Data4[0], interfaceUuid.Data4[1], interfaceUuid.Data4[2], interfaceUuid.Data4[3],
		interfaceUuid.Data4[4], interfaceUuid.Data4[5], interfaceUuid.Data4[6], interfaceUuid.Data4[7])
	log.Printf("TypeMgrUuid: {%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
		typeMgrUuid.Data1, typeMgrUuid.Data2, typeMgrUuid.Data3,
		typeMgrUuid.Data4[0], typeMgrUuid.Data4[1], typeMgrUuid.Data4[2], typeMgrUuid.Data4[3],
		typeMgrUuid.Data4[4], typeMgrUuid.Data4[5], typeMgrUuid.Data4[6], typeMgrUuid.Data4[7])
	log.Printf("Flags: 0x%X", flags)
	log.Printf("MaxCalls: %d", maxCalls)
	log.Printf("SDSize: %d", sdSize)
	log.Printf("Event data fields count: %d", len(eventData))

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write Microsoft-Windows-RPC function trace event 14: %s", GetWindowsErrorDescription(uint32(status)))
		return
	} else {
		log.Printf("Microsoft-Windows-RPC Event 14 (Function trace start) written successfully.")
	}
}
