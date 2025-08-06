package cmd

import (
	"fmt"
	"log"
	"math/rand"
	"os"
	"syscall"
	"unsafe"
)

func LogTcpIpEvent(regHandle syscall.Handle, processId uint32, localAddress []byte, remoteAddress []byte, processStartKey uint64, tcb string, verbose bool) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 1033
	eventDescriptor.Version = 1
	eventDescriptor.Channel = 16
	eventDescriptor.Level = 4
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000400000484

	evtStatus := uint32(0)
	compartment := uint32(0)

	tcbUTF16 := syscall.StringToUTF16(tcb)

	localAddressLength := uint32(len(localAddress))
	remoteAddressLength := uint32(len(remoteAddress))

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&localAddressLength))), Size: uint32(unsafe.Sizeof(localAddressLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&localAddress[0]))), Size: uint32(len(localAddress))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&remoteAddressLength))), Size: uint32(unsafe.Sizeof(remoteAddressLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&remoteAddress[0]))), Size: uint32(len(remoteAddress))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&evtStatus))), Size: uint32(unsafe.Sizeof(evtStatus))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processId))), Size: uint32(unsafe.Sizeof(processId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&compartment))), Size: uint32(unsafe.Sizeof(compartment))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&tcbUTF16[0]))), Size: uint32(len(tcbUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processStartKey))), Size: uint32(unsafe.Sizeof(processStartKey))},
	}

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write TCP/IP event: %s", GetWindowsErrorDescription(uint32(status)))
		return
	}
}

func WriteTcpipEvent(mode string, protocol string) {
	var providerGUID = GUID{0x2f07e2ee, 0x15db, 0x40f1, [8]byte{0x90, 0xef, 0x9d, 0x7b, 0xa2, 0x82, 0x18, 0x8a}}
	var regHandle syscall.Handle

	hr, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&providerGUID)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if hr != 0 {
		log.Printf("Failed to register provider: %d", hr)
		return
	}

	var amount = 0

	switch mode {
	case "spam":
		amount = 20000
	case "scan":
		amount = rand.Intn(128) + 1
	case "single":
		amount = 1
	}

	for i := 0; i < amount; i++ {
		var rportnumber int

		localAddress := []byte{0x02, 0x00, 0xE7, 0x22, 0x0A, 0xD3, 0x37, 0x15}
		// add 0000000000000000 to make it 16 bytes
		localAddress = append(localAddress, make([]byte, 8)...)

		remoteAddress := []byte{0x02, 0x00, 0xE7, 0x22, 0x0A, 0xD3, 0x37, 0x15}
		// add 0000000000000000 to make it 16 bytes
		remoteAddress = append(remoteAddress, make([]byte, 8)...)

		switch protocol {
		case "random":
			rportnumber = rand.Intn(65534) + 1
			// generate a rancom 16-bit number between 1 and 254 and place it in bit 6
			localAddress[6] = byte(rand.Intn(254) + 1)
			localAddress[7] = byte(rand.Intn(254) + 1)
			remoteAddress[4] = byte(rand.Intn(254) + 1)
			remoteAddress[5] = byte(rand.Intn(254) + 1)
		case "kerberos":
			rportnumber = 88
			localAddress[6] = byte(int(42))
			localAddress[7] = byte(int(42))
		case "smb":
			rportnumber = 445
			localAddress[6] = byte(int(42))
			localAddress[7] = byte(int(42))
		}

		processId := uint32(os.Getpid())

		lportnumber := rand.Intn(65534) + 1        // Generate a number between 1 and 65534 for the port
		localAddress[2] = byte(lportnumber >> 8)   // High byte
		localAddress[3] = byte(lportnumber & 0xFF) // Low byte

		// 0xE7 and 0x22 represent a 16-bit big-endian number 59170 < port

		remoteAddress[2] = byte(rportnumber >> 8)   // High byte
		remoteAddress[3] = byte(rportnumber & 0xFF) // Low byte
		remoteAddress[6] = byte(rand.Intn(254) + 1)
		remoteAddress[7] = byte(rand.Intn(254) + 1)

		localAddressIP := fmt.Sprintf("%d.%d.%d.%d", localAddress[4], localAddress[5], localAddress[6], localAddress[7])
		remoteAddressIP := fmt.Sprintf("%d.%d.%d.%d", remoteAddress[4], remoteAddress[5], remoteAddress[6], remoteAddress[7])

		log.Printf("Sending event %d, LocalAddress: %s:%d > RemoteAddress: %s:%d\n", i, localAddressIP, lportnumber, remoteAddressIP, rportnumber)

		processStartKey := uint64(4222124650660560)
		tcb := "0xFFFFBD0CCEE4E260"

		LogTcpIpEvent(regHandle, processId, localAddress, remoteAddress, processStartKey, tcb, true)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteInfiniteTcpipEvent() {
	var providerGUID = GUID{0x2f07e2ee, 0x15db, 0x40f1, [8]byte{0x90, 0xef, 0x9d, 0x7b, 0xa2, 0x82, 0x18, 0x8a}}
	var regHandle syscall.Handle

	hr, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&providerGUID)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if hr != 0 {
		log.Printf("Failed to register provider: %d", hr)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0
	for {
		if IsEscapePressed() {
			break
		}

		var rportnumber int
		localAddress := []byte{0x02, 0x00, 0xE7, 0x22, 0x0A, 0xD3, 0x37, 0x15}
		localAddress = append(localAddress, make([]byte, 8)...)

		remoteAddress := []byte{0x02, 0x00, 0xE7, 0x22, 0x0A, 0xD3, 0x37, 0x15}
		remoteAddress = append(remoteAddress, make([]byte, 8)...)

		rportnumber = rand.Intn(65534) + 1
		localAddress[6] = byte(rand.Intn(254) + 1)
		localAddress[7] = byte(rand.Intn(254) + 1)

		processId := uint32(os.Getpid())

		lportnumber := rand.Intn(65534) + 1
		localAddress[2] = byte(lportnumber >> 8)
		localAddress[3] = byte(lportnumber & 0xFF)

		remoteAddress[2] = byte(rportnumber >> 8)
		remoteAddress[3] = byte(rportnumber & 0xFF)
		remoteAddress[4] = byte(rand.Intn(254) + 1)
		remoteAddress[5] = byte(rand.Intn(254) + 1)
		remoteAddress[6] = byte(rand.Intn(254) + 1)
		remoteAddress[7] = byte(rand.Intn(254) + 1)

		processStartKey := uint64(4222124650660560)
		tcb := "0xFFFFBD0CCEE4E260"

		success := LogTcpIpEventQuiet(regHandle, processId, localAddress, remoteAddress, processStartKey, tcb)
		UpdateProviderStats("TCP/IP-Network", success)

		count++
	}
}

// LogTcpIpEventQuiet is a quiet version of LogTcpIpEvent for TUI mode
func LogTcpIpEventQuiet(regHandle syscall.Handle, processId uint32, localAddress []byte, remoteAddress []byte, processStartKey uint64, tcb string) bool {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 1033
	eventDescriptor.Version = 1
	eventDescriptor.Channel = 16
	eventDescriptor.Level = 4
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x8000000400000484

	evtStatus := uint32(0)
	compartment := uint32(0)

	tcbUTF16 := syscall.StringToUTF16(tcb)

	localAddressLength := uint32(len(localAddress))
	remoteAddressLength := uint32(len(remoteAddress))

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&localAddressLength))), Size: uint32(unsafe.Sizeof(localAddressLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&localAddress[0]))), Size: uint32(len(localAddress))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&remoteAddressLength))), Size: uint32(unsafe.Sizeof(remoteAddressLength))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&remoteAddress[0]))), Size: uint32(len(remoteAddress))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&evtStatus))), Size: uint32(unsafe.Sizeof(evtStatus))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processId))), Size: uint32(unsafe.Sizeof(processId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&compartment))), Size: uint32(unsafe.Sizeof(compartment))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&tcbUTF16[0]))), Size: uint32(len(tcbUTF16) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&processStartKey))), Size: uint32(unsafe.Sizeof(processStartKey))},
	}

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	return status == 0
}
