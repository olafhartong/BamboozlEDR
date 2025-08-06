package cmd

import (
	"encoding/binary"
	"fmt"
)

func decimalToLittleEndianHex(value uint32) string {
	bytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(bytes, value)
	return fmt.Sprintf("%x", bytes)
}
