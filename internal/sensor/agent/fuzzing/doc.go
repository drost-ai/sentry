// Package fuzzing holds the fuzz target of the agent configuration file.
// It lives apart from the agent's own tests, which link the whole
// platform: the fuzzer instruments every package of a test binary, and
// with the platform linked it managed only a few executions a minute.
package fuzzing
