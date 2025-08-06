package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"bamboozlEDR/internal"
)

type EventData struct {
	Data struct {
		Events            string `json:"events"`
		EventMetadata     string `json:"EventMetadata"`
		IsEventCompressed bool   `json:"IsEventCompressed"`
	} `json:"data"`
}

func WriteCyberEvent() error {
	fmt.Println("Emitting events into the tracesession (if you are running as SYSTEM)...")
	fmt.Println("This will take a while...")
	fmt.Println("The trace session is not used for anything, it's just for debugging...")
	fmt.Println("The events are not showing up in MDE, I kept the implementation for the sake of POC...")
	SequenceNumber := 49900

	jsonData, err := os.ReadFile("telemetry/sense-output.json")
	if err != nil {
		return fmt.Errorf("failed to read JSON file: %v", err)
	}

	jsonLines := strings.Split(string(jsonData), "\n")

	for _, line := range jsonLines {
		SequenceNumber++

		if strings.TrimSpace(line) == "" {
			continue
		}

		var eventData EventData
		err := json.Unmarshal([]byte(line), &eventData)
		if err != nil {
			fmt.Printf("Error parsing JSON line: %v\n", err)
			continue
		}

		var metadata struct {
			EventType  string `json:"EventType"`
			Consumers  int    `json:"Consumers"`
			Truncation int    `json:"Truncation"`
			RuleId     string `json:"RuleId"`
			UseCases   int    `json:"UseCases"`
		}

		err = json.Unmarshal([]byte(eventData.Data.EventMetadata), &metadata)
		if err != nil {
			fmt.Printf("Error parsing EventMetadata: %v\n", err)
			continue
		}

		err = internal.WriteETWEvent(
			"{cb2ff72d-d4e4-585d-33f9-f3a395c40be7}",
			"Microsoft.Windows.Sense.CyberEvents",
			eventData.Data.EventMetadata,
			eventData.Data.Events,
			SequenceNumber,
		)
		if err != nil {
			fmt.Printf("Failed to write cyber event: %v\n", err)
			continue
		}

		fmt.Printf("Emitted event with RuleId: %s\n", metadata.RuleId)
	}

	return nil
}
