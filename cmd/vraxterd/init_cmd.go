package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/vraxter/core/pkg/bootstrap"
)

func runInit(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vraxterd init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out-dir", ".", "target directory for generated keys and signed config.yaml")
	nonInteractive := fs.Bool("non-interactive", false, "accept default values for every bootstrap step without prompting")
	if err := fs.Parse(args); err != nil {
		return err
	}

	sess := bootstrap.NewSession()
	scanner := bufio.NewScanner(stdin)

	for {
		step, ok := sess.CurrentStep()
		if !ok {
			break
		}
		if *nonInteractive {
			if err := sess.Submit(step.Default); err != nil {
				return fmt.Errorf("non-interactive step %s: %w", step.ID, err)
			}
			continue
		}
		if err := promptAndSubmit(sess, step, stdin, scanner, stderr); err != nil {
			return err
		}
	}

	res, err := sess.Commit(*outDir)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func promptAndSubmit(sess *bootstrap.Session, step *bootstrap.Step, stdin io.Reader, scanner *bufio.Scanner, stderr io.Writer) error {
	for {
		fmt.Fprint(stderr, formatStepPrompt(step))
		answer, err := readStepAnswer(step.Kind, stdin, scanner, stderr)
		if err != nil {
			return err
		}
		if err := sess.Submit(answer); err != nil {
			fmt.Fprintf(stderr, "invalid input (%s): %v\n", step.ID, err)
			continue
		}
		return nil
	}
}

func readStepAnswer(kind bootstrap.StepKind, stdin io.Reader, scanner *bufio.Scanner, stderr io.Writer) (string, error) {
	if kind == bootstrap.StepSecret {
		if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			raw, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(stderr)
			if err != nil {
				return "", err
			}
			ans := string(raw)
			zeroBytes(raw)
			return ans, nil
		}
	}
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", err
		}
		return "", io.EOF
	}
	return scanner.Text(), nil
}

func formatStepPrompt(step *bootstrap.Step) string {
	var b strings.Builder
	b.WriteString(step.PromptKey)
	if len(step.Options) > 0 {
		vals := make([]string, 0, len(step.Options))
		for _, opt := range step.Options {
			vals = append(vals, opt.Value)
		}
		b.WriteString(" (")
		b.WriteString(strings.Join(vals, "/"))
		b.WriteString(")")
	}
	if step.Default != "" {
		b.WriteString(" [")
		b.WriteString(step.Default)
		b.WriteString("]")
	}
	b.WriteString(": ")
	return b.String()
}
