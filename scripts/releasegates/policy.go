package main

// Release owners review intentional changes to this policy with the
// affected gates and publication workflow. The evidence ledger cannot
// add or remove mandatory gates on its own.
const policyVersion = "v1"

var requiredGates = map[string]struct{}{
	"G-01": {}, "G-02": {}, "G-03": {}, "G-04": {}, "G-05": {},
	"G-06": {}, "G-07": {}, "G-08": {}, "G-09": {}, "G-10": {}, "G-11": {},
}
