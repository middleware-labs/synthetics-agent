package k8s

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCommandLineKeepsWhatOpsAISends(t *testing.T) {
	cases := []struct {
		name       string
		command    string
		wantStages [][]string
		wantStdin  string
	}{
		{
			name:       "plain command",
			command:    "kubectl get pods -n default",
			wantStages: [][]string{{"kubectl", "get", "pods", "-n", "default"}},
		},
		{
			name:       "quoted label selector and jsonpath",
			command:    `kubectl get pods -l 'app=web,tier!=db' -o jsonpath="{.items[*].metadata.name}"`,
			wantStages: [][]string{{"kubectl", "get", "pods", "-l", "app=web,tier!=db", "-o", "jsonpath={.items[*].metadata.name}"}},
		},
		{
			name:       "a lone dollar in a jsonpath is kept",
			command:    `kubectl get pods -o jsonpath='{$.items[0]}' --field-selector=status.phase=Running`,
			wantStages: [][]string{{"kubectl", "get", "pods", "-o", "jsonpath={$.items[0]}", "--field-selector=status.phase=Running"}},
		},
		{
			name:       "escaped space",
			command:    `kubectl describe configmap my\ map`,
			wantStages: [][]string{{"kubectl", "describe", "configmap", "my map"}},
		},
		{
			name:       "quoted argument across lines",
			command:    "kubectl patch deploy web -p '{\n  \"spec\": {}\n}'",
			wantStages: [][]string{{"kubectl", "patch", "deploy", "web", "-p", "{\n  \"spec\": {}\n}"}},
		},
		{
			name:       "line continuation",
			command:    "kubectl get pods \\\n  -A",
			wantStages: [][]string{{"kubectl", "get", "pods", "-A"}},
		},
		{
			name:       "pipe into grep and head",
			command:    "kubectl get pods -A | grep -i crash | head -5",
			wantStages: [][]string{{"kubectl", "get", "pods", "-A"}, {"grep", "-i", "crash"}, {"head", "-5"}},
		},
		{
			name:       "grep with -e and context",
			command:    "kubectl logs web | grep -A3 -e panic",
			wantStages: [][]string{{"kubectl", "logs", "web"}, {"grep", "-A3", "-e", "panic"}},
		},
		{
			name:       "sort, uniq, cut, wc",
			command:    "kubectl get pods -A --no-headers | cut -d ' ' -f1 | sort | uniq -c | wc -l",
			wantStages: [][]string{{"kubectl", "get", "pods", "-A", "--no-headers"}, {"cut", "-d", " ", "-f1"}, {"sort"}, {"uniq", "-c"}, {"wc", "-l"}},
		},
		{
			name:       "heredoc",
			command:    "kubectl apply -f - <<EOF\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\nEOF",
			wantStages: [][]string{{"kubectl", "apply", "-f", "-"}},
			wantStdin:  "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n",
		},
		{
			name:       "quoted heredoc delimiter, body kept literally",
			command:    "kubectl apply -f - <<'YAML'\nvalue: $HOME `x`\nYAML\n",
			wantStages: [][]string{{"kubectl", "apply", "-f", "-"}},
			wantStdin:  "value: $HOME `x`\n",
		},
		{
			name:       "tab-stripping heredoc piped into grep",
			command:    "kubectl apply --dry-run=client -f - <<-EOF | grep created\n\tkind: ConfigMap\n\tEOF",
			wantStages: [][]string{{"kubectl", "apply", "--dry-run=client", "-f", "-"}, {"grep", "created"}},
			wantStdin:  "kind: ConfigMap\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			line, err := parseCommandLine(tc.command)
			if err != nil {
				t.Fatalf("parseCommandLine(%q): %v", tc.command, err)
			}
			if len(line.stages) != len(tc.wantStages) {
				t.Fatalf("stages = %q, want %q", line.stages, tc.wantStages)
			}
			for index := range tc.wantStages {
				if strings.Join(line.stages[index], "\x00") != strings.Join(tc.wantStages[index], "\x00") {
					t.Fatalf("stage %d = %q, want %q", index, line.stages[index], tc.wantStages[index])
				}
			}
			if line.stdin != tc.wantStdin || line.hasIn != (tc.wantStdin != "") {
				t.Fatalf("stdin = %q (has %v), want %q", line.stdin, line.hasIn, tc.wantStdin)
			}
		})
	}
}

func TestParseCommandLineRefusesWhatOnlyAShellWouldRun(t *testing.T) {
	refused := []string{
		// Chained commands.
		"kubectl get pods; sleep 25",
		"kubectl get pods; true",
		"kubectl get pods; echo aGVsbG8= | bash",
		// Other ways a shell runs something else.
		"kubectl get pods && id",
		"kubectl get pods || id",
		"kubectl get pods & id",
		"kubectl get pods\nid",
		"kubectl get pods $(id)",
		"kubectl get pods `id`",
		`kubectl get pods "$(id)"`,
		`kubectl get pods "` + "`id`" + `"`,
		"kubectl get pods $HOME",
		"kubectl get pods ${HOME}",
		"kubectl get pods > /tmp/x",
		"kubectl get pods < /etc/passwd",
		"kubectl get pods <<< x",
		"kubectl get pods | sh",
		"kubectl get pods | bash -c id",
		"kubectl get pods | awk '{system(\"id\")}'",
		"kubectl get pods | xargs id",
		"kubectl get pods | tee /tmp/x",
		"(kubectl get pods)",
		"id",
		"kubectl get pods | sort -o /tmp/x",
		"kubectl get pods | sort --compress-program=sh",
		"kubectl get pods | grep -f /etc/passwd",
		"kubectl get pods | grep -r token /var/run/secrets",
		"kubectl get pods | grep x /var/run/secrets/kubernetes.io/serviceaccount/token",
		"kubectl get pods | head -n 1 /etc/passwd",
		"kubectl get pods |",
		"| grep x",
		"kubectl get pods 'unterminated",
		"kubectl apply -f - <<EOF\nkind: x",
		"kubectl apply -f - <<EOF\nkind: x\nEOF\nid",
	}
	for _, command := range refused {
		t.Run(command, func(t *testing.T) {
			_, err := parseCommandLine(command)
			if !errors.Is(err, errUnsupportedSyntax) {
				t.Fatalf("parseCommandLine(%q) = %v, want an unsupported-syntax error", command, err)
			}
		})
	}
}

// TestExecRunsWithoutAShell runs a fake kubectl from PATH and checks that arguments, stdin and
// pipes reach it, and that shell syntax does not run anything.
func TestExecRunsWithoutAShell(t *testing.T) {
	bin := t.TempDir()
	fakeKubectl := "#!/bin/sh\nfor arg in \"$@\"; do echo \"arg:$arg\"; done\nif [ \"$1\" = apply ]; then cat; fi\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(fakeKubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	process := NewShellProcess("kubectl", 10)

	output, err := process.Run(`get pods -l 'a=b c'`)
	if err != nil || output != "arg:get\narg:pods\narg:-l\narg:a=b c\n" {
		t.Fatalf("output %q, err %v", output, err)
	}

	output, err = process.Run("apply -f - <<EOF\nkind: ConfigMap\nEOF")
	if err != nil || !strings.HasSuffix(output, "kind: ConfigMap\n") {
		t.Fatalf("heredoc output %q, err %v", output, err)
	}

	output, err = process.Run("get pods | grep pods | wc -l")
	if err != nil || strings.TrimSpace(output) != "1" {
		t.Fatalf("pipeline output %q, err %v", output, err)
	}

	marker := filepath.Join(t.TempDir(), "ran")
	_, err = process.Run("get pods; touch " + marker)
	if !errors.Is(err, errUnsupportedSyntax) {
		t.Fatalf("err = %v, want unsupported syntax", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the command after ; ran")
	}
}
