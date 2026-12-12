package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"

	llama "github.com/goccy/go-llama"
)

// attempts is how many programs the coder may write for one request
// before the builder gives up.
const attempts = 3

// builder builds the apps: it has the coder write a program, deploys it
// on a fork of the app, and, when the program fails there, gives the
// coder the failure to fix. One model writes one program at a time, so
// the builds are queued.
type builder struct {
	coder *coder
	jobs  chan buildJob
}

// buildJob is a request to build an app, or with change, to change one.
type buildJob struct {
	space  *space
	change string
}

func newBuilder(c *coder) *builder {
	return &builder{coder: c, jobs: make(chan buildJob, 64)}
}

// enqueue queues a build. It refuses one for a space already building.
func (b *builder) enqueue(s *space, change string) error {
	building := false
	s.updateStatus(func(st *spaceStatus) {
		building = st.Building
		if !building {
			st.Building, st.Error, st.Writing = true, "", ""
			st.BuildSteps = []string{"Waiting for the coder"}
		}
	})
	if building {
		return errors.New("the app is being built already")
	}
	select {
	case b.jobs <- buildJob{space: s, change: change}:
		return nil
	default:
		s.updateStatus(func(st *spaceStatus) { st.Building, st.Error = false, "too many builds are waiting" })
		return errors.New("too many builds are waiting")
	}
}

// run builds the queued apps until ctx ends.
func (b *builder) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-b.jobs:
			err := b.build(ctx, job)
			job.space.updateStatus(func(st *spaceStatus) {
				st.Building = false
				if err != nil {
					st.Error = err.Error()
				}
			})
			if err != nil {
				log.Printf("space %s: build: %v", job.space.id, err)
			}
		}
	}
}

func (b *builder) build(ctx context.Context, job buildJob) error {
	s := job.space
	step := func(format string, args ...any) {
		s.updateStatus(func(st *spaceStatus) { st.BuildSteps = append(st.BuildSteps, fmt.Sprintf(format, args...)) })
	}
	first, err := b.conversation(ctx, job)
	if err != nil {
		return err
	}
	conversation := first
	for attempt := 1; attempt <= attempts; attempt++ {
		step("Writing the program (attempt %d of %d)", attempt, attempts)
		s.updateStatus(func(st *spaceStatus) { st.Writing = "" })
		program, err := b.coder.write(ctx, conversation, uint32(attempt), func(piece string) {
			s.updateStatus(func(st *spaceStatus) { st.Writing += piece })
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			// A reply without a program: ask again, sampled otherwise.
			step("The reply had no program: %v", err)
			continue
		}
		if s.statusNow().Generation == 0 {
			step("Testing it in a new machine")
		} else {
			step("Testing it in a fork of the app, on a copy of its data")
		}
		err = s.deploy(ctx, []byte(program))
		var problem *appProblem
		if errors.As(err, &problem) {
			step("It failed: %s", problem.text)
			// The model is shown the last failure only: the earlier ones
			// would fill its context.
			conversation = append(slices.Clip(first),
				llama.Message{Role: "assistant", Content: "```python\n" + program + "```"},
				llama.Message{Role: "user", Content: "The app failed: " + problem.text +
					"\nFix the program. Reply with the whole corrected program in one ```python block."},
			)
			continue
		}
		if err != nil {
			return err
		}
		if job.change != "" {
			if err := s.addChange(job.change); err != nil {
				return err
			}
		}
		step("Deployed: generation %d is live", s.statusNow().Generation)
		return nil
	}
	return fmt.Errorf("no program worked after %d attempts", attempts)
}

// conversation is what the coder is asked first: the app to build, or
// the app's program and the change to make to it, with what the app
// printed lately (its errors among it).
func (b *builder) conversation(ctx context.Context, job buildJob) ([]llama.Message, error) {
	s := job.space
	build := llama.Message{Role: "user", Content: "Build this app: " + s.request}
	if job.change == "" {
		return []llama.Message{build}, nil
	}
	s.mu.Lock()
	program := string(s.program)
	s.mu.Unlock()
	recent, err := s.recentOutput(ctx)
	if err != nil {
		return nil, err
	}
	return []llama.Message{
		build,
		{Role: "assistant", Content: "```python\n" + program + "```"},
		{Role: "user", Content: "Change the app: " + job.change +
			"\nThe app has data that must be kept. Only if the change needs a new column in an existing table, add the column with ALTER TABLE ... ADD COLUMN in a try block that ignores sqlite3.OperationalError." +
			"\nThe end of the program's output, its errors among it:\n" + recent +
			"\nReply with the whole changed program in one ```python block."},
	}, nil
}

// recentOutput is the end of what the app's program printed, from its
// machine, woken if it sleeps.
func (s *space) recentOutput(ctx context.Context) (string, error) {
	s.gate.RLock()
	defer s.gate.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	vm, _, err := s.runningLocked(ctx)
	if err != nil {
		return "", err
	}
	return appLog(ctx, vm), nil
}
