package cmd

import (
	"fmt"
	"log"
	"math/rand"
	"os"
	"syscall"
	"unsafe"
)

var LdapClientProviderGuid = GUID{0x099614a5, 0x5dd7, 0x4788, [8]byte{0x8b, 0xc9, 0xe2, 0x9f, 0x43, 0xdb, 0x28, 0xfc}}

const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randomString(length int) string {
	b := make([]byte, length)
	for i := range b {
		b[i] = charset[rand.Intn(len(charset))]
	}
	return string(b)
}

func WriteRandomLdapEvent() {
	log.Println("Emitting LDAP Client search events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&LdapClientProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register LDAP provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	for i := 0; i < 1338; i++ {
		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d", hr)
			return
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())

		searchFilter := randomString(rand.Intn(55) + 10)
		distinguishedName := randomString(rand.Intn(55) + 10)
		attributeList := "cn,sn" // no impact on the capping of the event

		LogSearchEvent(regHandle, 0, searchFilter, distinguishedName, attributeList, processId, 0x1, 0x10, i, true)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteInfiniteRandomLdapEvent() {
	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&LdapClientProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register LDAP provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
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

		processId := uint32(os.Getpid())
		searchFilter := randomString(rand.Intn(55) + 10)
		distinguishedName := randomString(rand.Intn(55) + 10)
		attributeList := "cn,sn"

		success := LogSearchEventQuiet(regHandle, 0, searchFilter, distinguishedName, attributeList, processId, 0x1, 0x10, count)
		UpdateProviderStats("LDAP-Client", success)

		count++
	}
}

func WriteLdapEvent() {
	fmt.Println("Emitting LDAP Client search events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&LdapClientProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register LDAP provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	for i := 0; i < 1; i++ {
		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d", hr)
			return
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())

		searchFilter := "objectGUID=*" // ADexplorer search filter
		distinguishedName := "DC=i.am.in.your.logs,DC=now"
		attributeList := "cn,sn"

		LogSearchEvent(regHandle, 0, searchFilter, distinguishedName, attributeList, processId, 0x1, 0x10, i, true)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteSharpHoundLdapEvent() {
	log.Println("Emitting LDAP Client SharpHound search events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&LdapClientProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register LDAP provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	searchFilters := []string{
		"(objectClass=*)",
		"(objectclass=domain)",
		"(|(samaccounttype=805306369)(objectClass=container)(samaccounttype=805306368)(|(samaccounttype=268435456)(samaccounttype=268435457)(samaccounttype=536870912)(samaccounttype=536870913))(objectclass=domain)(objectcategory=organizationalUnit)(&(objectcategory=groupPolicyContainer)(flags=*))(primarygroupid=*))",
		"member=*",
		"(|(samaccounttype=805306369)(samaccounttype=805306368)(|(samaccounttype=268435456)(samaccounttype=268435457)(samaccounttype=536870912)(samaccounttype=536870913))(objectcategory=organizationalUnit)(objectClass=container))",
		"(objectClass=configuration)",
		"(objectclass=pKICertificateTemplate)",
		"(objectClass=certificationAuthority)",
		"(objectCategory=pKIEnrollmentService)",
		"(objectClass=msPKI-Enterprise-Oid)",
		"(&(samaccounttype=805306369)(!(objectclass=msDS-GroupManagedServiceAccount))(!(objectclass=msDS-ManagedServiceAccount)))",
		"(& (lDAPDisplayName=container) (! (isdefunct=TRUE)))",
		"(& (lDAPDisplayName=domainDNS) (! (isdefunct=TRUE)))",
		"(&(|(objectClass=user)(objectClass=group))(objectGuid=\\75\\f2\\7c\\61\\da\\f1\\83\\44\\bb\\ee\\d2\\3b\\18\\a5\\0c\\6d))",
		"(samaccountname=SWIN-6$)",
		"(objectsid=\\01\\05\\00\\00\\00\\00\\00\\05\\15\\00\\00\\00\\7A\\9D\\04\\66\\38\\42\\FF\\6B\\35\\7A\\99\\EB\\00\\02\\00\\00)",
		"(objectsid=\\01\\05\\00\\00\\00\\00\\00\\05\\15\\00\\00\\00\\7A\\9D\\04\\66\\38\\42\\FF\\6B\\35\\7A\\99\\EB\\05\\02\\00\\00)",
		"(objectsid=\\01\\05\\00\\00\\00\\00\\00\\05\\15\\00\\00\\00\\7A\\9D\\04\\66\\38\\42\\FF\\6B\\35\\7A\\99\\EB\\07\\02\\00\\00)",
		"(objectsid=\\01\\05\\00\\00\\00\\00\\00\\05\\15\\00\\00\\00\\7A\\9D\\04\\66\\38\\42\\FF\\6B\\35\\7A\\99\\EB\\29\\02\\00\\00)",
		"(objectsid=\\01\\05\\00\\00\\00\\00\\00\\05\\15\\00\\00\\00\\7A\\9D\\04\\66\\38\\42\\FF\\6B\\35\\7A\\99\\EB\\0E\\02\\00\\00)",
		"(objectsid=\\01\\05\\00\\00\\00\\00\\00\\05\\15\\00\\00\\00\\7A\\9D\\04\\66\\38\\42\\FF\\6B\\35\\7A\\99\\EB\\0F\\02\\00\\00)",
	}
	fmt.Printf("Number of search filters: %d\n", len(searchFilters))

	for i, searchFilter := range searchFilters {

		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d", hr)
			return
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())

		distinguishedName := "DC=i.am.in.your.logs,DC=now"
		attributeList := "cn,sn"

		log.Printf("Emitting searchFilter: %s\n", searchFilter)

		LogSearchEvent(regHandle, 0, searchFilter, distinguishedName, attributeList, processId, 0x1, 0x10, i, true)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func LogSearchEvent(regHandle syscall.Handle, scopeOfSearch uint32, searchFilter, distinguishedName, attributeList string, processId uint32, keyword uint64, channel uint8, iteration int, verbose bool) {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 30
	eventDescriptor.Version = 0
	eventDescriptor.Channel = channel
	eventDescriptor.Level = 2
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = keyword

	littleEndianProcessId := decimalToLittleEndianHex(processId)

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&scopeOfSearch))), Size: uint32(unsafe.Sizeof(scopeOfSearch))},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(searchFilter)))), Size: uint32((len(searchFilter) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(distinguishedName)))), Size: uint32((len(distinguishedName) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(attributeList)))), Size: uint32((len(attributeList) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&littleEndianProcessId))), Size: uint32(len(littleEndianProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&keyword))), Size: uint32(unsafe.Sizeof(keyword))},
	}

	if verbose {
		// log.Printf("scopeOfSearch: %d\n", scopeOfSearch)
		log.Printf("searchFilter: %s\n", searchFilter)
		log.Printf("distinguishedName: %s\n", distinguishedName)
		// log.Printf("attributeList: %s\n", attributeList)
		// fmt.Printf("processId: %s\n", littleEndianProcessId)
		// fmt.Printf("keyword: %x\n", keyword)
		// fmt.Printf("channel: %d\n", channel)
	}

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write LDAP event: %s", GetWindowsErrorDescription(uint32(status)))
		return
	} else {
		log.Printf("LDAP Event %d written successfully.", iteration)
	}
}

// LogSearchEventQuiet is a quiet version of LogSearchEvent for TUI mode
func LogSearchEventQuiet(regHandle syscall.Handle, scopeOfSearch uint32, searchFilter, distinguishedName, attributeList string, processId uint32, keyword uint64, channel uint8, iteration int) bool {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 30
	eventDescriptor.Version = 0
	eventDescriptor.Channel = channel
	eventDescriptor.Level = 2
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = keyword

	littleEndianProcessId := decimalToLittleEndianHex(processId)

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&scopeOfSearch))), Size: uint32(unsafe.Sizeof(scopeOfSearch))},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(searchFilter)))), Size: uint32((len(searchFilter) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(distinguishedName)))), Size: uint32((len(distinguishedName) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(attributeList)))), Size: uint32((len(attributeList) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&littleEndianProcessId))), Size: uint32(len(littleEndianProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&keyword))), Size: uint32(unsafe.Sizeof(keyword))},
	}

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	return status == 0
}

// WriteInfiniteRandomLdapEventOriginal uses the original LogSearchEvent approach that works reliably
func WriteInfiniteRandomLdapEventOriginal() {
	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&LdapClientProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register LDAP provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0
	for {
		if IsEscapePressed() {
			break
		}

		// Use original GUID creation method like the working WriteRandomLdapEvent function
		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			// Don't break, just skip this iteration
			continue
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		processId := uint32(os.Getpid())
		searchFilter := randomString(rand.Intn(55) + 10)
		distinguishedName := randomString(rand.Intn(55) + 10)
		attributeList := "cn,sn"

		// Use the LogSearchEventWithResult that returns success status
		success := LogSearchEventWithResult(regHandle, 0, searchFilter, distinguishedName, attributeList, processId, 0x1, 0x10, count)
		UpdateProviderStats("LDAP-Client", success)

		count++
	}
}

// LogSearchEventWithResult is based on the original LogSearchEvent but returns success status
func LogSearchEventWithResult(regHandle syscall.Handle, scopeOfSearch uint32, searchFilter, distinguishedName, attributeList string, processId uint32, keyword uint64, channel uint8, iteration int) bool {
	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 30
	eventDescriptor.Version = 0
	eventDescriptor.Channel = channel
	eventDescriptor.Level = 2
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = keyword

	littleEndianProcessId := decimalToLittleEndianHex(processId)

	eventData := []EventDataDescriptor{
		{Ptr: uint64(uintptr(unsafe.Pointer(&scopeOfSearch))), Size: uint32(unsafe.Sizeof(scopeOfSearch))},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(searchFilter)))), Size: uint32((len(searchFilter) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(distinguishedName)))), Size: uint32((len(distinguishedName) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(attributeList)))), Size: uint32((len(attributeList) + 1) * 2)},
		{Ptr: uint64(uintptr(unsafe.Pointer(&littleEndianProcessId))), Size: uint32(len(littleEndianProcessId))},
		{Ptr: uint64(uintptr(unsafe.Pointer(&keyword))), Size: uint32(unsafe.Sizeof(keyword))},
	}

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	return status == 0
}
