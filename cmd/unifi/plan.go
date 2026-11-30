package main

// The commands that change the console share one pattern: work out the steps
// from what's there now, print them, and run them only with -apply. Running
// one again once its changes are in place prints "nothing to change".

import (
	"flag"
	"fmt"
)

// step is one change: what it does, in plain words, and how to make it.
type step struct {
	say string
	run func() error
}

func applySteps(steps []step, apply bool) error {
	if len(steps) == 0 {
		fmt.Println("nothing to change")
		return nil
	}
	for _, s := range steps {
		if !apply {
			fmt.Println(s.say)
			continue
		}
		if err := s.run(); err != nil {
			return fmt.Errorf("%s: %w", s.say, err)
		}
		fmt.Println(s.say, "... done")
	}
	if !apply {
		fmt.Println("\nnothing changed yet; run again with -apply to make these changes")
	}
	return nil
}

// parseArgs parses flags that come before, between or after the other
// arguments, so both `dns add -apply x y` and `dns add x y -apply` work.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}
