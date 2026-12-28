package k8s

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The agent used to run each command with `sh -c`, so a request could run any program on the
// agent's host. Commands are now parsed here and run without a shell (see ShellProcess.Exec).
// What OpsAI sends keeps working:
//
//   - one kubectl invocation, with single quotes, double quotes and backslash escapes;
//   - a heredoc (`<<EOF`, `<<'EOF'`, `<<-EOF`), passed to kubectl as stdin, as `apply -f -` needs;
//   - a pipeline into read-only text filters (grep, head, tail, wc, sort, uniq, cut), each limited
//     to flags that read only stdin.
//
// Anything else a shell would act on (;, &, ||, &&, redirects, subshells, $(…), backticks,
// variables) is refused with an error that says so. Nothing is expanded.

// commandLine is a parsed command: the kubectl invocation, the filters its output is piped
// through, and the heredoc body to give kubectl as stdin.
type commandLine struct {
	stages [][]string
	stdin  string
	hasIn  bool
}

// errUnsupportedSyntax wraps every refusal, so callers can tell a refused command from one that
// failed to run.
var errUnsupportedSyntax = errors.New("unsupported command syntax")

func unsupported(format string, args ...any) error {
	return fmt.Errorf("%w: %s; the agent runs kubectl without a shell", errUnsupportedSyntax, fmt.Sprintf(format, args...))
}

// parseCommandLine parses command into a commandLine and checks every stage against the rules
// above.
func parseCommandLine(command string) (commandLine, error) {
	tokens, heredoc, rest, hasNewline, err := splitLine(command)
	if err != nil {
		return commandLine{}, err
	}

	line := commandLine{}
	if heredoc != nil {
		body, err := heredocBody(rest, *heredoc, hasNewline)
		if err != nil {
			return commandLine{}, err
		}
		line.stdin, line.hasIn = body, true
	} else if strings.TrimSpace(rest) != "" {
		return commandLine{}, unsupported("more than one line")
	}

	stage := []string{}
	for _, token := range tokens {
		if token.pipe {
			if len(stage) == 0 {
				return commandLine{}, unsupported("empty pipeline stage")
			}
			line.stages = append(line.stages, stage)
			stage = []string{}
			continue
		}
		stage = append(stage, token.word)
	}
	if len(stage) == 0 {
		return commandLine{}, unsupported("empty pipeline stage")
	}
	line.stages = append(line.stages, stage)

	if line.stages[0][0] != "kubectl" {
		return commandLine{}, unsupported("the command must start with kubectl")
	}
	for _, filter := range line.stages[1:] {
		if err := checkFilter(filter); err != nil {
			return commandLine{}, err
		}
	}
	return line, nil
}

// token is a word, or a pipe between stages.
type token struct {
	word string
	pipe bool
}

// heredocStart is a `<<` on the first line: its delimiter, and whether `<<-` strips leading tabs.
type heredocStart struct {
	delimiter string
	stripTabs bool
}

// splitLine splits a command up to its first unquoted newline into words and pipes the way a
// POSIX shell would, without expanding anything, and finds a heredoc start if there is one. It
// returns what follows that newline (a heredoc body, or nothing) and whether there was one.
func splitLine(line string) ([]token, *heredocStart, string, bool, error) {
	var (
		tokens  []token
		heredoc *heredocStart
		word    strings.Builder
		inWord  bool
	)
	endWord := func() {
		if inWord {
			tokens = append(tokens, token{word: word.String()})
			word.Reset()
			inWord = false
		}
	}

	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		char := runes[i]
		switch {
		case char == ' ' || char == '\t':
			endWord()

		case char == '\n':
			endWord()
			return tokens, heredoc, string(runes[i+1:]), true, nil

		case char == '\'':
			end := indexRune(runes, i+1, '\'')
			if end < 0 {
				return nil, nil, "", false, unsupported("unterminated single quote")
			}
			word.WriteString(string(runes[i+1 : end]))
			inWord = true
			i = end

		case char == '"':
			i++
			for ; i < len(runes) && runes[i] != '"'; i++ {
				switch runes[i] {
				case '\\':
					// In double quotes a backslash only escapes these.
					if i+1 < len(runes) && strings.ContainsRune("\\\"$`", runes[i+1]) {
						i++
					}
				case '$', '`':
					if err := checkExpansion(runes, i); err != nil {
						return nil, nil, "", false, err
					}
				}
				word.WriteRune(runes[i])
			}
			if i >= len(runes) {
				return nil, nil, "", false, unsupported("unterminated double quote")
			}
			inWord = true

		case char == '\\':
			if i+1 >= len(runes) {
				return nil, nil, "", false, unsupported("trailing backslash")
			}
			i++
			if runes[i] == '\n' {
				// A line continuation, as in a shell.
				continue
			}
			word.WriteRune(runes[i])
			inWord = true

		case char == '|':
			if i+1 < len(runes) && runes[i+1] == '|' {
				return nil, nil, "", false, unsupported("||")
			}
			endWord()
			tokens = append(tokens, token{pipe: true})

		case char == '<':
			if i+1 >= len(runes) || runes[i+1] != '<' || (i+2 < len(runes) && runes[i+2] == '<') {
				return nil, nil, "", false, unsupported("input redirection")
			}
			if heredoc != nil {
				return nil, nil, "", false, unsupported("more than one heredoc")
			}
			endWord()
			start, next, err := readHeredocStart(runes, i+2)
			if err != nil {
				return nil, nil, "", false, err
			}
			heredoc = &start
			i = next - 1

		case char == '$' || char == '`':
			if err := checkExpansion(runes, i); err != nil {
				return nil, nil, "", false, err
			}
			word.WriteRune(char)
			inWord = true

		case strings.ContainsRune(";&>()", char):
			return nil, nil, "", false, unsupported("%q", string(char))

		default:
			word.WriteRune(char)
			inWord = true
		}
	}
	endWord()
	return tokens, heredoc, "", false, nil
}

// checkExpansion refuses what a shell would expand at runes[i]: a backtick, $( or ${, or $ and a
// name. A lone $ (as in a jsonpath) is kept as it is.
func checkExpansion(runes []rune, i int) error {
	if runes[i] == '`' {
		return unsupported("command substitution")
	}
	if i+1 >= len(runes) {
		return nil
	}
	next := runes[i+1]
	switch {
	case next == '(':
		return unsupported("command substitution")
	case next == '{' || next == '_' || next == '?' || next == '@' || next == '*' || next == '#' || next == '$' || next == '!' ||
		(next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') || (next >= '0' && next <= '9'):
		return unsupported("variable expansion")
	}
	return nil
}

func indexRune(runes []rune, from int, target rune) int {
	for i := from; i < len(runes); i++ {
		if runes[i] == target {
			return i
		}
	}
	return -1
}

// readHeredocStart reads `-`, spaces and the delimiter after `<<`, quoted or not, and returns
// the index after it.
func readHeredocStart(runes []rune, i int) (heredocStart, int, error) {
	start := heredocStart{}
	if i < len(runes) && runes[i] == '-' {
		start.stripTabs = true
		i++
	}
	for i < len(runes) && (runes[i] == ' ' || runes[i] == '\t') {
		i++
	}
	var delimiter strings.Builder
	for i < len(runes) && !strings.ContainsRune(" \t|\n", runes[i]) {
		switch runes[i] {
		case '\'', '"':
			end := indexRune(runes, i+1, runes[i])
			if end < 0 {
				return heredocStart{}, 0, unsupported("unterminated heredoc delimiter")
			}
			delimiter.WriteString(string(runes[i+1 : end]))
			i = end + 1
		default:
			delimiter.WriteRune(runes[i])
			i++
		}
	}
	if delimiter.Len() == 0 {
		return heredocStart{}, 0, unsupported("heredoc without a delimiter")
	}
	start.delimiter = delimiter.String()
	return start, i, nil
}

// heredocBody returns the lines of rest up to the delimiter line. Nothing in it is expanded:
// OpsAI sends manifests, which a shell would only expand with an unquoted delimiter.
func heredocBody(rest string, start heredocStart, hasNewline bool) (string, error) {
	if !hasNewline {
		return "", unsupported("heredoc without a body")
	}
	lines := strings.Split(rest, "\n")
	var body strings.Builder
	for index, line := range lines {
		if start.stripTabs {
			line = strings.TrimLeft(line, "\t")
		}
		if line == start.delimiter {
			for _, after := range lines[index+1:] {
				if strings.TrimSpace(after) != "" {
					return "", unsupported("text after the heredoc")
				}
			}
			return body.String(), nil
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	return "", unsupported("heredoc not terminated by %q", start.delimiter)
}

// filterSpec is what a pipeline filter may be given: short flags without a value, short flags
// that take one, whether a bare number (head -5) is allowed, and how many operands it takes.
// Every allowed flag reads only stdin and writes only stdout.
type filterSpec struct {
	flags         string
	valueFlags    string
	numericFlag   bool
	operands      int
	patternFlagOK bool // grep -e PATTERN replaces the operand
}

var filters = map[string]filterSpec{
	"grep":  {flags: "ivEFGwxcnoqshHlL", valueFlags: "ABCme", operands: 1, patternFlagOK: true},
	"egrep": {flags: "ivwxcnoqshHlL", valueFlags: "ABCme", operands: 1, patternFlagOK: true},
	"fgrep": {flags: "ivwxcnoqshHlL", valueFlags: "ABCme", operands: 1, patternFlagOK: true},
	"head":  {valueFlags: "nc", numericFlag: true},
	"tail":  {valueFlags: "nc", numericFlag: true},
	"wc":    {flags: "lwcm"},
	"sort":  {flags: "bdfghinMrRsuVz", valueFlags: "kt"},
	"uniq":  {flags: "cdiuz", valueFlags: "fsw"},
	"cut":   {flags: "sz", valueFlags: "bcdf"},
}

// checkFilter checks a pipeline stage against filters. Long options are refused: several read
// or write files (grep --file, sort --output) or run programs (sort --compress-program).
func checkFilter(argv []string) error {
	name := argv[0]
	spec, ok := filters[name]
	if !ok {
		return unsupported("piping into %q (allowed: grep, egrep, fgrep, head, tail, wc, sort, uniq, cut)", name)
	}
	operands := 0
	sawPatternFlag := false
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			operands += len(argv) - i - 1
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			operands++
			continue
		}
		if strings.HasPrefix(arg, "--") {
			return unsupported("long option %q for %s", arg, name)
		}
		flags := arg[1:]
		if spec.numericFlag {
			if _, err := strconv.Atoi(flags); err == nil {
				continue
			}
		}
		for position, flag := range flags {
			if strings.ContainsRune(spec.flags, flag) {
				continue
			}
			if !strings.ContainsRune(spec.valueFlags, flag) {
				return unsupported("option -%c for %s", flag, name)
			}
			if flag == 'e' {
				sawPatternFlag = true
			}
			// The value is the rest of this argument, or the next one.
			if position == len(flags)-1 {
				if i+1 >= len(argv) {
					return unsupported("option -%c for %s needs a value", flag, name)
				}
				i++
			}
			break
		}
	}
	allowed := spec.operands
	if spec.patternFlagOK && sawPatternFlag {
		allowed = 0
	}
	if operands > allowed {
		return unsupported("%s reads only its input here; it was given a file or extra operand", name)
	}
	return nil
}
