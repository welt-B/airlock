// Package sandbox manages isolated scratch workspaces, path-jailed structured
// file patching, and canonical git diff generation for Airlock's autonomous
// code-fix verification loop.
package sandbox

const (
	// EditOpReplace replaces a single unique literal substring in an existing file.
	EditOpReplace = "replace"
	// EditOpCreate creates a new file that does not already exist in the workspace.
	EditOpCreate = "create"

	// PatchStatusVerified indicates the generated patch applied cleanly and passed verification tests.
	PatchStatusVerified = "verified"
	// PatchStatusFailed indicates patch generation, application, or verification tests failed.
	PatchStatusFailed = "failed"
	// PatchStatusSkipped indicates code fixing was skipped for this run.
	PatchStatusSkipped = "skipped"
)

// FileEdit describes a structured file mutation emitted by the coder agent.
type FileEdit struct {
	Path      string `json:"path"`
	Operation string `json:"operation"`
	Search    string `json:"search,omitempty"`
	Replace   string `json:"replace"`
}

// PatchProposal captures the persisted outcome of sandboxed fix attempts.
type PatchProposal struct {
	Status        string   `json:"status"`
	Explanation   string   `json:"explanation,omitempty"`
	UnifiedDiff   string   `json:"unified_diff,omitempty"`
	TestOutput    string   `json:"test_output,omitempty"`
	RunnerBackend string   `json:"runner_backend,omitempty"`
	FailureReason string   `json:"failure_reason,omitempty"`
	TouchedFiles  []string `json:"touched_files,omitempty"`
	Attempts      int      `json:"attempts,omitempty"`
}
