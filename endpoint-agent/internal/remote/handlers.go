package remote

import "context"

// Job type wire names (<= 20 characters).
const (
	JobSvcList    = "svc_list"
	JobSvcControl = "svc_control"
	JobProcList   = "proc_list"
	JobProcKill   = "proc_kill"
	JobFileGet    = "file_get"
	JobFilePut    = "file_put"
)

// (JobStorageScan, "storage_scan", is declared with its implementation in storage.go.)

// Capability strings announced in the check-in.
const (
	CapServices  = "remote:services"
	CapProcesses = "remote:processes"
	CapFiles     = "remote:files"
)

// Deps are the production dependencies of the remote tools.
type Deps struct {
	StateDir string    // the agent's state directory (always denied to file jobs)
	T        Transport // agent_transfer (the API client)
	R        Runner    // nil = ExecRunner
	// Volumes lists the mounted volumes for the storage scan (the collector's disk list); nil leaves the scan answering volumes_unavailable.
	Volumes func(ctx context.Context) ([]Volume, error)
}

// Handlers returns the job handlers by job type.
func (d Deps) Handlers() map[string]Handler {
	r := d.R
	if r == nil {
		r = ExecRunner{}
	}
	svc := Services{B: NewServiceBackend(r)}
	procs := Procs{B: NewProcBackend()}
	files := Files{Policy: NewHostPolicy(d.StateDir), T: d.T}
	return map[string]Handler{
		JobSvcList:     svc.List,
		JobSvcControl:  svc.Control,
		JobProcList:    procs.List,
		JobProcKill:    procs.Kill,
		JobFileGet:     files.Get,
		JobFilePut:     files.Put,
		JobStorageScan: Storage{Policy: NewHostPolicy(d.StateDir), Volumes: d.Volumes}.Scan,
	}
}
