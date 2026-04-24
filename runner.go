package main

import (
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// runTasks executes each task sequentially, streams progress through the live UI,
// and returns the classified results.
func runTasks(tasks []Task, timeoutSec int, outDir string) []Result {
	results := make([]Result, len(tasks))

	ui := newLiveUI(len(tasks))
	ui.start()

	for i, t := range tasks {
		taskLabel := fmt.Sprintf("%s %s %s",
			colorProto(t.Protocol),
			bold(t.Name),
			dim(fmt.Sprintf("[%s]", t.Category)))
		ui.setCurrentTask(taskLabel)

		start := time.Now()
		cmd := exec.Command(t.Command, t.Args...)
		cmd.Dir = outDir

		if t.PipeStdin != "" {
			cmd.Stdin = strings.NewReader(t.PipeStdin)
		}

		var outBytes []byte
		var err error

		done := make(chan struct{})
		go func() {
			outBytes, err = cmd.CombinedOutput()
			close(done)
		}()

		taskTimeout := timeoutSec
		if t.TimeoutSec > 0 {
			taskTimeout = t.TimeoutSec
		}

		select {
		case <-done:
		case <-time.After(time.Duration(taskTimeout) * time.Second):
			if cmd.Process != nil {
				cmd.Process.Kill()
			}
			<-done
			err = fmt.Errorf("timeout after %ds", taskTimeout)
		}

		r := classifyResult(t, string(outBytes), err, time.Since(start))
		ui.completeTask(formatResultLine(r))
		results[i] = r
	}

	ui.setCurrentTask("")
	ui.stop()

	return results
}

// classifyResult interprets raw nxc output + exec error into a Result.
// Pure — takes execution outputs, returns a populated Result. Unit-testable.
func classifyResult(t Task, output string, execErr error, elapsed time.Duration) Result {
	r := Result{
		Task:    t,
		Output:  output,
		Elapsed: elapsed,
	}

	if adErr := parseADError(output); adErr != "" {
		r.Success = false
		r.Err = adErr
	} else if execErr != nil {
		// nxc often exits non-zero even when it produced useful output.
		// Tentatively mark success; the data check below may override.
		r.Success = true
		r.Err = execErr.Error()
	} else {
		r.Success = true
	}

	// Kerberos clock skew is module-level, not a hard failure.
	if strings.Contains(output, "KRB_AP_ERR_SKEW") {
		r.Success = true
		r.ClockSkew = true
	}

	hasData, dataCount, hasErrors := validateOutput(output)
	r.DataLines = dataCount

	// Non-zero exit + no useful data = real failure. Non-zero + data = success;
	// clear the exit-code error so the output speaks for itself.
	if r.Err != "" && !hasData && !hasErrors {
		r.Success = false
	} else if r.Err != "" && (hasData || hasErrors) {
		r.Err = ""
	}

	switch {
	case r.ClockSkew:
		r.NoData = true
	case r.Success && hasErrors:
		r.NoData = true
		r.AccessDenied = true
	case r.Success && !hasData:
		r.NoData = true
	}

	return r
}

// formatResultLine renders a single-line progress entry for the completed task.
func formatResultLine(r Result) string {
	elapsed := dim(fmt.Sprintf("%.1fs", r.Elapsed.Seconds()))
	proto := colorProto(r.Task.Protocol)
	name := r.Task.Name
	tmpl := "  %s  %s %-28s %s  %s"

	switch {
	case r.ClockSkew:
		return fmt.Sprintf(tmpl,
			BrightYlw+"○"+Reset, proto, name, elapsed,
			BrightYlw+"clock skew — adjust time with faketime or ntpdate"+Reset)
	case r.Success && r.AccessDenied:
		return fmt.Sprintf(tmpl,
			BrightYlw+"○"+Reset, proto, name, elapsed,
			BrightYlw+"access denied / insufficient privileges"+Reset)
	case r.Success && r.NoData:
		return fmt.Sprintf(tmpl,
			BrightYlw+"○"+Reset, proto, name, elapsed,
			BrightYlw+"no data returned"+Reset)
	case r.Success:
		return fmt.Sprintf(tmpl,
			BrightGrn+"✓"+Reset, proto, name, elapsed,
			dim(fmt.Sprintf("(%d lines)", r.DataLines)))
	default:
		return fmt.Sprintf(tmpl,
			BrightRed+"✗"+Reset, proto, name, elapsed,
			Red+r.Err+Reset)
	}
}
