// Command countfindings reads leakhound's --format=json result on stdin and
// prints the number of findings. Used by release-smoke.sh (no jq needed).
package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	var result struct {
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&result); err != nil {
		fmt.Fprintln(os.Stderr, "countfindings:", err)
		os.Exit(1)
	}
	fmt.Println(len(result.Findings))
}
