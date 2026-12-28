package k8s

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"time"
)

// ShellProcess runs a kubectl command line. Despite the name it uses no shell: the command is
// parsed by parseCommandLine and every stage runs directly (see cmdline.go for what is allowed).
type ShellProcess struct {
	Command         string
	StripNewlines   bool
	ReturnErrOutput bool
	Timeout         int // in seconds
}

// NewShellProcess creates a new ShellProcess
func NewShellProcess(command string, timeout int) *ShellProcess {
	return &ShellProcess{
		Command:         command,
		StripNewlines:   false,
		ReturnErrOutput: true,
		Timeout:         timeout,
	}
}

// Run executes the command with the given arguments
func (s *ShellProcess) Run(args string) (string, error) {
	commands := args
	if args != "" && !strings.HasPrefix(commands, s.Command) {
		commands = s.Command + " " + commands
	} else if args == "" {
		commands = s.Command
	}

	return s.Exec(commands)
}

// Exec runs the command line and returns its output: the last stage's stdout, or every stage's
// stderr when the pipeline fails and ReturnErrOutput is set, as `sh -c` did.
func (s *ShellProcess) Exec(commands string) (string, error) {
	line, err := parseCommandLine(commands)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(s.Timeout)*time.Second)
	defer cancel()

	var stdout, stderr bytes.Buffer
	err = runPipeline(ctx, line, &stdout, &stderr)

	if ctx.Err() == context.DeadlineExceeded {
		return "", ctx.Err()
	}
	if err != nil {
		if s.ReturnErrOutput && stderr.Len() > 0 {
			return stderr.String(), nil
		}
		return "", err
	}

	output := stdout.String()
	if s.StripNewlines {
		output = strings.TrimSpace(output)
	}
	return output, nil
}

// runPipeline starts every stage, each reading the previous one's stdout, and waits for all of
// them. Like a shell, it reports the last stage's exit status.
func runPipeline(ctx context.Context, line commandLine, stdout, stderr io.Writer) error {
	commands := make([]*exec.Cmd, len(line.stages))
	for index, argv := range line.stages {
		// #nosec G204 -- argv comes from parseCommandLine: kubectl first, then allowlisted
		// read-only filters, and no shell runs it.
		commands[index] = exec.CommandContext(ctx, argv[0], argv[1:]...)
		commands[index].Stderr = stderr
	}
	if line.hasIn {
		commands[0].Stdin = strings.NewReader(line.stdin)
	}
	for index := 0; index < len(commands)-1; index++ {
		pipe, err := commands[index].StdoutPipe()
		if err != nil {
			return err
		}
		commands[index+1].Stdin = pipe
	}
	commands[len(commands)-1].Stdout = stdout

	started := 0
	var startErr error
	for _, command := range commands {
		if startErr = command.Start(); startErr != nil {
			break
		}
		started++
	}

	if startErr != nil {
		// The stages already running would block on a pipe nobody reads.
		for index := 0; index < started; index++ {
			_ = commands[index].Process.Kill()
		}
	}

	var lastErr error
	for index := 0; index < started; index++ {
		if err := commands[index].Wait(); index == len(commands)-1 {
			lastErr = err
		}
	}
	if startErr != nil {
		return errors.Join(startErr, lastErr)
	}
	return lastErr
}
