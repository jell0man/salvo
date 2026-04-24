package main

import "time"

type Config struct {
	Target       string
	Domain       string
	User         string
	UserFile     string
	Pass         string
	PassFile     string
	Hash         string
	SID          string
	OutDir       string
	Timeout      int
	Category     string
	LocalAuth    bool
	Kerberos     bool
	KCache       bool
	ProtoAlive   map[string]bool
	AvailModules map[string]map[string]bool // protocol -> set of module names
}

type Task struct {
	Name       string
	Category   string
	Protocol   string
	Module     string // if this task uses -M <module>, store the module name here
	Command    string
	Args       []string
	OutFile    string
	PipeStdin  string // optional string to feed to stdin
	TimeoutSec int    // per-task timeout override (0 = use global)
}

type Result struct {
	Task         Task
	Success      bool
	NoData       bool // auth succeeded but no meaningful output (e.g. SAM dump with no admin privs)
	ClockSkew    bool // Kerberos clock skew error (module-level, not necessarily system-level)
	AccessDenied bool // more specific form of NoData — output contained access-denied markers
	DataLines    int  // count of meaningful (non-boilerplate, non-error) lines in output
	Output       string
	Err          string
	Elapsed      time.Duration
	Skipped      bool
}
