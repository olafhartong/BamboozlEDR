package cmd

import (
	"fmt"
	"log"
	"math/rand"
	"os"
	"syscall"
	"time"
	"unsafe"
)

var WmiActivityProviderGuid = GUID{0x1418ef04, 0xb0b4, 0x4623, [8]byte{0xbf, 0x7e, 0xd7, 0x4a, 0xb4, 0x7b, 0xbd, 0xaa}}

func WriteRandomWmiEvent() {
	log.Println("Emitting WMI Activity events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	for i := 0; i < 100; i++ {
		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d", hr)
			return
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())
		creationTime := uint64(time.Now().UnixNano() / 100) // Convert to Windows FILETIME format

		correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
			activityId.Data1, activityId.Data2, activityId.Data3,
			activityId.Data4[0], activityId.Data4[1],
			activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

		className := randomWmiClassName()
		methodName := randomWmiMethodName()
		implementationClass := randomWmiImplementationClass()
		clientMachine := "WORKSTATION-" + randomString(3)
		clientMachineFQDN := clientMachine + ".domain.local"
		user := "DOMAIN\\" + randomString(8)
		namespaceName := randomWmiNamespace()

		LogWmiEvent(regHandle, correlationId, uint32(rand.Intn(1000)), uint32(i), className, methodName,
			implementationClass, clientMachine, clientMachineFQDN, user, processId, creationTime, namespaceName, true, i, true)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteWmiEvent() {
	fmt.Println("Emitting WMI Activity events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	processId := uint32(os.Getpid())
	creationTime := uint64(time.Now().UnixNano() / 100) // Convert to Windows FILETIME format

	correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		activityId.Data1, activityId.Data2, activityId.Data3,
		activityId.Data4[0], activityId.Data4[1],
		activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

	className := "Win32_Process"
	methodName := "Create"
	implementationClass := "CIMWin32"
	clientMachine := "ImInYour"
	clientMachineFQDN := "iminyour.logs.now"
	user := "ARENDEL\\Olaf"
	namespaceName := "root\\cimv2"

	LogWmiEvent(regHandle, correlationId, 1337, 1, className, methodName,
		implementationClass, clientMachine, clientMachineFQDN, user, processId, creationTime, namespaceName, false, 0, true)

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteSuspiciousWmiEvent() {
	log.Println("Emitting suspicious WMI Activity events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	suspiciousActivities := []struct {
		className           string
		methodName          string
		implementationClass string
		namespace           string
		user                string
	}{
		{"Win32_Process", "Create", "CIMWin32", "root\\cimv2", "SYSTEM"},
		{"Win32_Service", "Create", "CIMWin32", "root\\cimv2", "NT AUTHORITY\\SYSTEM"},
		{"Win32_LogicalDisk", "ChkDsk", "CIMWin32", "root\\cimv2", "DOMAIN\\admin"},
		{"Win32_Share", "Create", "CIMWin32", "root\\cimv2", "WORKGROUP\\user"},
		{"Win32_ScheduledJob", "Create", "CIMWin32", "root\\cimv2", "BUILTIN\\Administrators"},
		{"Win32_ComputerSystem", "JoinDomainOrWorkgroup", "CIMWin32", "root\\cimv2", "DOMAIN\\admin"},
		{"Win32_UserAccount", "Create", "CIMWin32", "root\\cimv2", "SYSTEM"},
		{"Win32_NetworkAdapter", "Reset", "CIMWin32", "root\\cimv2", "NT SERVICE\\NetworkService"},
		{"Win32_Product", "Install", "CIMWin32", "root\\cimv2", "DOMAIN\\serviceaccount"},
		{"Win32_Registry", "SetStringValue", "CIMWin32", "root\\default", "BUILTIN\\Users"},
	}

	for i, activity := range suspiciousActivities {
		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d", hr)
			return
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())
		creationTime := uint64(time.Now().UnixNano() / 100)

		correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
			activityId.Data1, activityId.Data2, activityId.Data3,
			activityId.Data4[0], activityId.Data4[1],
			activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

		clientMachine := "SUSPICIOUS-" + randomString(4)
		clientMachineFQDN := clientMachine + ".evil.corp"

		log.Printf("Emitting suspicious WMI activity: %s.%s", activity.className, activity.methodName)

		LogWmiEvent(regHandle, correlationId, uint32(rand.Intn(9999)), uint32(i), activity.className, activity.methodName,
			activity.implementationClass, clientMachine, clientMachineFQDN, activity.user, processId, creationTime, activity.namespace, false, i, true)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func LogWmiEvent(regHandle syscall.Handle, correlationId string, groupOperationId, operationId uint32,
	className, methodName, implementationClass, clientMachine, clientMachineFQDN, user string,
	clientProcessId uint32, clientProcessCreationTime uint64, namespaceName string, isLocal bool, iteration int, verbose bool) {

	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 22 // WMI Activity Event ID
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 4    // Informational
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x4000000000000000 // WMI keyword

	// Convert boolean to byte (0 or 1)
	var isLocalByte byte = 0
	if isLocal {
		isLocalByte = 1
	}

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(correlationId)))), Size: uint32((len(correlationId) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&groupOperationId))), Size: uint32(unsafe.Sizeof(groupOperationId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&operationId))), Size: uint32(unsafe.Sizeof(operationId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(className)))), Size: uint32((len(className) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(methodName)))), Size: uint32((len(methodName) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(implementationClass)))), Size: uint32((len(implementationClass) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(clientMachine)))), Size: uint32((len(clientMachine) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(clientMachineFQDN)))), Size: uint32((len(clientMachineFQDN) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(user)))), Size: uint32((len(user) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientProcessId))), Size: uint32(unsafe.Sizeof(clientProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientProcessCreationTime))), Size: uint32(unsafe.Sizeof(clientProcessCreationTime))},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(namespaceName)))), Size: uint32((len(namespaceName) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&isLocalByte))), Size: uint32(unsafe.Sizeof(isLocalByte))},
	}

	if verbose {
		log.Printf("CorrelationId: %s", correlationId)
		log.Printf("ClassName: %s", className)
		log.Printf("MethodName: %s", methodName)
		log.Printf("User: %s", user)
		log.Printf("NamespaceName: %s", namespaceName)
	}

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write WMI event: %s", GetWindowsErrorDescription(uint32(status)))
		return
	} else {
		if verbose {
			if isLocal {
				log.Printf("WMI Event 22 (local) %d written successfully.", iteration)
			} else {
				log.Printf("WMI Event 22 (remote) %d written successfully.", iteration)
			}
		}
	}
}

func randomWmiClassName() string {
	classes := []string{
		"Win32_Process",
		"Win32_Service",
		"Win32_LogicalDisk",
		"Win32_ComputerSystem",
		"Win32_OperatingSystem",
		"Win32_UserAccount",
		"Win32_Share",
		"Win32_NetworkAdapter",
		"Win32_Product",
		"Win32_Registry",
		"Win32_EventLog",
		"Win32_ScheduledJob",
		"Win32_SystemDriver",
		"Win32_PrintJob",
		"Win32_SecurityCenter",
	}
	return classes[rand.Intn(len(classes))]
}

func randomWmiMethodName() string {
	methods := []string{
		"Create",
		"Delete",
		"Modify",
		"Start",
		"Stop",
		"Pause",
		"Resume",
		"Terminate",
		"Reset",
		"Install",
		"Uninstall",
		"Configure",
		"GetSecurityDescriptor",
		"SetSecurityDescriptor",
		"ExecQuery",
	}
	return methods[rand.Intn(len(methods))]
}

func randomWmiImplementationClass() string {
	implementations := []string{
		"CIMWin32",
		"Win32Provider",
		"CIMProvider",
		"WMIProvider",
		"SystemProvider",
	}
	return implementations[rand.Intn(len(implementations))]
}

func randomWmiNamespace() string {
	namespaces := []string{
		"root\\cimv2",
		"root\\default",
		"root\\security",
		"root\\wmi",
		"root\\microsoft\\windows\\defender",
		"root\\subscription",
		"root\\policy",
		"root\\standardcimv2",
		"root\\rsop",
		"root\\interop",
		"root\\cimv2\\security",
		"root\\cimv2\\security\\microsoft\\windows\\defender",
		"root\\cimv2\\security\\microsoft\\windows\\defender\\antivirus",
		"root\\cimv2\\security\\microsoft\\windows\\defender\\antivirus\\scan",
		"root\\cimv2\\security\\microsoft\\windows\\defender\\antivirus\\scan\\history",
		"root\\cimv2\\security\\microsoft\\windows\\defender\\antivirus\\scan\\history\\last",
		"root\\cimv2\\security\\microsoft\\windows\\defender\\antivirus\\scan\\history\\last\\1",
		"root\\cimv2\\security\\microsoft\\windows\\defender\\antivirus\\scan\\history\\last\\2",
	}
	return namespaces[rand.Intn(len(namespaces))]
}

// Event ID 11 functions
func WriteRandomWmiEvent11() {
	log.Println("Emitting WMI Activity Event 11 events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	for i := 0; i < 100; i++ {
		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d", hr)
			return
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())
		creationTime := uint64(time.Now().UnixNano() / 100)

		correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
			activityId.Data1, activityId.Data2, activityId.Data3,
			activityId.Data4[0], activityId.Data4[1],
			activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

		operation := randomWmiOperation()
		clientMachine := "ImInYour-" + randomString(3)
		clientMachineFQDN := clientMachine + ".logs.now"
		user := "ARENDEL\\" + randomString(8)
		namespaceName := randomWmiNamespace()
		isLocal := rand.Intn(2) == 1

		LogWmiEvent11(regHandle, correlationId, uint32(rand.Intn(1000)), uint32(i), operation,
			clientMachine, clientMachineFQDN, user, processId, creationTime, namespaceName, isLocal, i, true)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteWmiEvent11() {
	fmt.Println("Emitting WMI Activity Event 11...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	processId := uint32(os.Getpid())
	creationTime := uint64(time.Now().UnixNano() / 100)

	correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		activityId.Data1, activityId.Data2, activityId.Data3,
		activityId.Data4[0], activityId.Data4[1],
		activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

	operation := "IWbemServices::ExecQuery - SELECT * FROM Win32_Process"
	clientMachine := "ImInYour"
	clientMachineFQDN := "iminyour.logs.now"
	user := "ARENDEL\\Olaf"
	namespaceName := "root\\cimv2"

	LogWmiEvent11(regHandle, correlationId, 1337, 1, operation,
		clientMachine, clientMachineFQDN, user, processId, creationTime, namespaceName, false, 0, true)

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteSuspiciousWmiEvent11() {
	log.Println("Emitting suspicious WMI Activity Event 11 events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	suspiciousOperations := []struct {
		operation string
		namespace string
		user      string
		isLocal   bool
	}{
		{"IWbemServices::ExecQuery - SELECT * FROM Win32_Process WHERE CommandLine LIKE '%powershell%'", "root\\cimv2", "SYSTEM", false},
		{"IWbemServices::ExecQuery - SELECT * FROM Win32_Service WHERE State='Running'", "root\\cimv2", "NT AUTHORITY\\SYSTEM", true},
		{"IWbemServices::ExecQuery - SELECT * FROM Win32_ComputerSystem", "root\\cimv2", "ARENDEL\\olaf-admin", false},
		{"IWbemServices::CreateInstanceEnum - Win32_Process", "root\\cimv2", "WORKGROUP\\user", false},
		{"IWbemServices::ExecQuery - SELECT * FROM Win32_LoggedOnUser", "root\\cimv2", "BUILTIN\\Administrators", true},
		{"IWbemServices::ExecQuery - SELECT * FROM Win32_Share", "root\\cimv2", "ARENDEL\\olaf-admin", false},
		{"IWbemServices::ExecQuery - SELECT * FROM Win32_UserAccount WHERE Disabled=False", "root\\cimv2", "SYSTEM", false},
		{"IWbemServices::ExecQuery - SELECT * FROM Win32_Group WHERE LocalAccount=True", "root\\cimv2", "NT SERVICE\\NetworkService", true},
		{"IWbemServices::ExecQuery - SELECT * FROM Win32_NetworkAdapter WHERE NetEnabled=True", "root\\cimv2", "ARENDEL\\serviceaccount", false},
		{"IWbemServices::ExecQuery - SELECT * FROM Win32_StartupCommand", "root\\cimv2", "BUILTIN\\Users", true},
	}

	for i, activity := range suspiciousOperations {
		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d", hr)
			return
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())
		creationTime := uint64(time.Now().UnixNano() / 100)

		correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
			activityId.Data1, activityId.Data2, activityId.Data3,
			activityId.Data4[0], activityId.Data4[1],
			activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

		clientMachine := "SUSPICIOUS-" + randomString(4)
		clientMachineFQDN := clientMachine + ".i.am.in.your.logs.now"

		log.Printf("Emitting suspicious WMI operation: %s", activity.operation)

		LogWmiEvent11(regHandle, correlationId, uint32(rand.Intn(9999)), uint32(i), activity.operation,
			clientMachine, clientMachineFQDN, activity.user, processId, creationTime, activity.namespace, activity.isLocal, i, true)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteLocalWmiEvent11() {
	log.Println("Emitting local WMI Activity Event 11...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	processId := uint32(os.Getpid())
	creationTime := uint64(time.Now().UnixNano() / 100)

	correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		activityId.Data1, activityId.Data2, activityId.Data3,
		activityId.Data4[0], activityId.Data4[1],
		activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

	operation := "IWbemServices::ExecQuery - SELECT * FROM Win32_ComputerSystem"
	clientMachine := "LOCAL-HOST"
	clientMachineFQDN := "localhost.i.am.in.your.logs.now"
	user := "NT AUTHORITY\\SYSTEM"
	namespaceName := "root\\cimv2"

	LogWmiEvent11(regHandle, correlationId, 1, 1, operation,
		clientMachine, clientMachineFQDN, user, processId, creationTime, namespaceName, true, 0, true)

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteRemoteWmiEvent11() {
	log.Println("Emitting remote WMI Activity Event 11...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	processId := uint32(os.Getpid())
	creationTime := uint64(time.Now().UnixNano() / 100)

	correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		activityId.Data1, activityId.Data2, activityId.Data3,
		activityId.Data4[0], activityId.Data4[1],
		activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

	operation := "IWbemServices::ExecQuery - SELECT * FROM Win32_Process WHERE Name='cmd.exe'"
	clientMachine := "REMOTE-ATTACKER"
	clientMachineFQDN := "remote-attacker.i.am.in.your.logs.now"
	user := "ARENDEL\\olaf"
	namespaceName := "root\\cimv2"

	LogWmiEvent11(regHandle, correlationId, 1337, 1, operation,
		clientMachine, clientMachineFQDN, user, processId, creationTime, namespaceName, false, 0, true)

	procEventUnregister.Call(uintptr(regHandle))
}

func LogWmiEvent11(regHandle syscall.Handle, correlationId string, groupOperationId, operationId uint32,
	operation, clientMachine, clientMachineFQDN, user string,
	clientProcessId uint32, clientProcessCreationTime uint64, namespaceName string, isLocal bool, iteration int, verbose bool) {

	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 11 // WMI Activity Event ID 11
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 4    // Informational
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x4000000000000000 // WMI keyword

	// Convert boolean to byte (0 or 1)
	var isLocalByte byte = 0
	if isLocal {
		isLocalByte = 1
	}

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(correlationId)))), Size: uint32((len(correlationId) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&groupOperationId))), Size: uint32(unsafe.Sizeof(groupOperationId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&operationId))), Size: uint32(unsafe.Sizeof(operationId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(operation)))), Size: uint32((len(operation) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(clientMachine)))), Size: uint32((len(clientMachine) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(clientMachineFQDN)))), Size: uint32((len(clientMachineFQDN) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(user)))), Size: uint32((len(user) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientProcessId))), Size: uint32(unsafe.Sizeof(clientProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientProcessCreationTime))), Size: uint32(unsafe.Sizeof(clientProcessCreationTime))},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(namespaceName)))), Size: uint32((len(namespaceName) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&isLocalByte))), Size: uint32(unsafe.Sizeof(isLocalByte))},
	}

	if verbose {
		log.Printf("CorrelationId: %s", correlationId)
		log.Printf("Operation: %s", operation)
		log.Printf("User: %s", user)
		log.Printf("NamespaceName: %s", namespaceName)
		log.Printf("IsLocal: %t", isLocal)
	}

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write WMI event 11: %s", GetWindowsErrorDescription(uint32(status)))
		return
	} else {
		if verbose {
			log.Printf("WMI Event 11 %d written successfully.", iteration)
		}
	}
}

func randomWmiOperation() string {
	operations := []string{
		"IWbemServices::ExecQuery - SELECT * FROM Win32_Process",
		"IWbemServices::ExecQuery - SELECT * FROM Win32_Service",
		"IWbemServices::ExecQuery - SELECT * FROM Win32_ComputerSystem",
		"IWbemServices::ExecQuery - SELECT * FROM Win32_OperatingSystem",
		"IWbemServices::ExecQuery - SELECT * FROM Win32_UserAccount",
		"IWbemServices::ExecQuery - SELECT * FROM Win32_Share",
		"IWbemServices::ExecQuery - SELECT * FROM Win32_NetworkAdapter",
		"IWbemServices::ExecQuery - SELECT * FROM Win32_LogicalDisk",
		"IWbemServices::CreateInstanceEnum - Win32_Process",
		"IWbemServices::CreateInstanceEnum - Win32_Service",
		"IWbemServices::CreateInstanceEnum - Win32_ComputerSystem",
		"IWbemServices::GetObject - Win32_Process",
		"IWbemServices::GetObject - Win32_Service",
		"IWbemServices::PutInstance - Win32_Process",
		"IWbemServices::DeleteInstance - Win32_Process",
		"IWbemServices::ExecMethod - Win32_Process.Create",
		"IWbemServices::ExecMethod - Win32_Service.StartService",
		"IWbemServices::ExecMethod - Win32_Service.StopService",
		"IWbemServices::ExecNotificationQuery - SELECT * FROM Win32_ProcessStartTrace",
		"IWbemServices::ExecNotificationQuery - SELECT * FROM Win32_ProcessStopTrace",
	}
	return operations[rand.Intn(len(operations))]
}

func WriteInfiniteRandomWmiEvent() {
	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0
	for {
		if IsEscapePressed() {
			break
		}

		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			UpdateProviderStats("WMI-Activity", false)
			continue
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())
		creationTime := uint64(time.Now().UnixNano() / 100)

		correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
			activityId.Data1, activityId.Data2, activityId.Data3,
			activityId.Data4[0], activityId.Data4[1],
			activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

		className := randomWmiClassName()
		methodName := randomWmiMethodName()
		implementationClass := randomWmiImplementationClass()
		clientMachine := "ImInYour-" + randomString(3)
		clientMachineFQDN := clientMachine + ".domain.local"
		user := "DOMAIN\\" + randomString(8)
		namespaceName := randomWmiNamespace()

		success := LogWmiEventQuiet(regHandle, correlationId, uint32(rand.Intn(1000)), uint32(count), className, methodName,
			implementationClass, clientMachine, clientMachineFQDN, user, processId, creationTime, namespaceName, true, count)
		UpdateProviderStats("WMI-Activity", success)

		count++
	}
}

// LogWmiEventQuiet is a quiet version of LogWmiEvent for TUI mode
func LogWmiEventQuiet(regHandle syscall.Handle, correlationId string, groupOperationId, operationId uint32,
	className, methodName, implementationClass, clientMachine, clientMachineFQDN, user string,
	clientProcessId uint32, clientProcessCreationTime uint64, namespaceName string, isLocal bool, iteration int) bool {

	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 5
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16
	eventDescriptor.Level = 4
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x4000000000000000

	// Convert boolean to byte (0 or 1)
	var isLocalByte byte = 0
	if isLocal {
		isLocalByte = 1
	}

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(correlationId)))), Size: uint32((len(correlationId) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&groupOperationId))), Size: uint32(unsafe.Sizeof(groupOperationId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&operationId))), Size: uint32(unsafe.Sizeof(operationId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(className)))), Size: uint32((len(className) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(methodName)))), Size: uint32((len(methodName) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(implementationClass)))), Size: uint32((len(implementationClass) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(clientMachine)))), Size: uint32((len(clientMachine) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(clientMachineFQDN)))), Size: uint32((len(clientMachineFQDN) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(user)))), Size: uint32((len(user) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientProcessId))), Size: uint32(unsafe.Sizeof(clientProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&clientProcessCreationTime))), Size: uint32(unsafe.Sizeof(clientProcessCreationTime))},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(namespaceName)))), Size: uint32((len(namespaceName) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&isLocalByte))), Size: uint32(unsafe.Sizeof(isLocalByte))},
	}

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	return status == 0
}

func WriteInfiniteRandomWmiEvent11() {
	log.Println("Starting infinite WMI Activity Event 11 events... Press ESC to stop")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&WmiActivityProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register WMI provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0
	for {
		if IsEscapePressed() {
			log.Printf("Escape pressed. Sent %d WMI Event 11s.", count)
			break
		}

		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d, continuing...", hr)
			continue
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())
		creationTime := uint64(time.Now().UnixNano() / 100)

		correlationId := fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
			activityId.Data1, activityId.Data2, activityId.Data3,
			activityId.Data4[0], activityId.Data4[1],
			activityId.Data4[2], activityId.Data4[3], activityId.Data4[4], activityId.Data4[5], activityId.Data4[6], activityId.Data4[7])

		operation := randomWmiOperation()
		clientMachine := "ImInYour-" + randomString(3)
		clientMachineFQDN := clientMachine + ".logs.now"
		user := "ARENDEL\\" + randomString(8)
		namespaceName := randomWmiNamespace()
		isLocal := rand.Intn(2) == 1

		LogWmiEvent11(regHandle, correlationId, uint32(rand.Intn(1000)), uint32(count), operation,
			clientMachine, clientMachineFQDN, user, processId, creationTime, namespaceName, isLocal, count, false)

		count++
		// if count%100 == 0 {
		// 	log.Printf("Sent %d WMI Event 11s...", count)
		// }
	}
}
