package internal

import (
	"fmt"

	"github.com/Microsoft/go-winio/pkg/etw"
	"github.com/google/uuid"
)

// GenerateUUID generates a new UUID string
func GenerateUUID() string {
	return uuid.New().String()
}

// WriteETWEvent writes an event to the specified ETW provider
func WriteETWEvent(providerGUID, providerName, eventMetadata, events string, sequenceNumber int) error {
	// Create a new provider
	provider, err := etw.NewProvider(providerName, nil)
	if err != nil {
		return fmt.Errorf("failed to create provider: %v", err)
	}
	defer provider.Close()

	// Write the event
	err = provider.WriteEvent(
		// "CyberSecurityEvent", // Message string
		"CyberSecurity", // Message string
		etw.WithEventOpts(etw.WithLevel(etw.LevelInfo)),
		etw.WithFields(
			etw.StringField("EventMetadata", eventMetadata),
			etw.Uint8Field("IsEventCompressed", 0),
			etw.StringField("PartA_iKey", "P-WDATP"),
			etw.Uint32Field("SenseEpoch", 2897472),
			etw.Uint32Field("SenseSeqNum", uint32(sequenceNumber)),
			etw.StringField("events", events),
			// etw.StringField("id", GenerateUUID()),
			etw.StringField("id", "32623739663636652D623439612D346631322D623538632D65666162323861333463613400623065303963363165666237373966613664613537616130383539663265653137303930373165640031302E383739322E32363130302E333737350031323931393237362D663833362D346635362D613738382D3030623337343864343132330036336666636633312D353135382D343837332D396166612D34303530653562363439353600630075007000630061006B006500000065393539636531372D303965622D343662652D623239302D30303534663363656162356100005B5D00640C0400000000000C00"),
		),
	)
	if err != nil {
		return fmt.Errorf("failed to write event: %v", err)
	}

	return nil
}
