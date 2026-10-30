// Package fuzzing holds the fuzz targets of the files drostctl sensor
// reads (the sensor profile, the operator's kubeconfig, the state file).
// They live apart from sensorctl's own tests, which link the whole
// platform: the fuzzer instruments every package of a test binary, and
// with the platform linked it managed only a few executions a minute.
package fuzzing
