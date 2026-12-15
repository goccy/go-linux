package spaces

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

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
	coder     *coder
	modelIdle time.Duration // how long the model stays loaded after a build
	jobs      chan buildJob
}

// buildJob is a request to build an app, or with change, to change one.
type buildJob struct {
	space  *space
	change string
}

func newBuilder(c *coder, modelIdle time.Duration) *builder {
	return &builder{coder: c, modelIdle: modelIdle, jobs: make(chan buildJob, 64)}
}

// enqueue queues a build. It refuses one for a space already building.
func (b *builder) enqueue(s *space, change string) error {
	building := false
	s.updateStatus(func(st *spaceStatus) {
		building = st.Building
		if !building {
			st.Building, st.Asked, st.Error, st.Writing = true, change, "", ""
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

// run builds the queued apps until ctx ends. The model is loaded by
// the first build, and unloaded when no build has come for modelIdle.
func (b *builder) run(ctx context.Context) {
	defer b.unloadModel()
	var idle <-chan time.Time // fires when the loaded model has been idle
	for {
		select {
		case <-ctx.Done():
			return
		case <-idle:
			b.unloadModel()
			idle = nil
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
			if b.coder.loaded() {
				idle = time.After(b.modelIdle)
			}
		}
	}
}

func (b *builder) build(ctx context.Context, job buildJob) error {
	s := job.space
	step := func(format string, args ...any) {
		s.updateStatus(func(st *spaceStatus) { st.BuildSteps = append(st.BuildSteps, fmt.Sprintf(format, args...)) })
	}
	// The changes the new program has, kept with it.
	var changes []string
	if job.change != "" {
		changes = append(slices.Clip(s.changes()), job.change)
	}
	first, err := conversation(ctx, job)
	if err != nil {
		return err
	}
	if !b.coder.loaded() {
		step("Loading the model")
		start := time.Now()
		if err := b.coder.load(); err != nil {
			return err
		}
		log.Printf("the model is loaded (%.1f s)", time.Since(start).Seconds())
	}
	conversation := first
	for attempt := 1; attempt <= attempts; attempt++ {
		step("Writing the program (attempt %d of %d)", attempt, attempts)
		s.updateStatus(func(st *spaceStatus) { st.Writing = "" })
		page, err := b.coder.write(ctx, conversation, uint32(attempt), func(piece string) {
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
		if cur := s.current.Load(); job.change != "" && cur != nil && page == cur.Program["page.jsx"] {
			step("The reply was the app as it is: asking again")
			conversation = append(slices.Clip(first),
				llama.Message{Role: "assistant", Content: "```jsx\n" + page + "```"},
				llama.Message{Role: "user", Content: "That is the app as it was: it does not do this yet: " + job.change +
					"\nChange app/page.jsx so that it does. Reply with the whole changed file in one ```jsx block."},
			)
			continue
		}
		if s.statusNow().Generation == 0 {
			step("Testing it in a new machine")
		} else {
			step("Testing it in a fork of the app, on a copy of its data")
		}
		err = s.deploy(ctx, program{"page.jsx": page}, changes)
		var problem *appProblem
		if errors.As(err, &problem) {
			step("It failed: %s", problem.text)
			// The model is shown the last failure only: the earlier ones
			// would fill its context.
			conversation = append(slices.Clip(first),
				llama.Message{Role: "assistant", Content: "```jsx\n" + page + "```"},
				llama.Message{Role: "user", Content: "The app failed: " + problem.text +
					"\nFix app/page.jsx. Reply with the whole corrected file in one ```jsx block."},
			)
			continue
		}
		if err != nil {
			return err
		}
		step("Deployed: generation %d is live", s.statusNow().Generation)
		return nil
	}
	return fmt.Errorf("no program worked after %d attempts", attempts)
}

// unloadModel unloads the model, if it is loaded.
func (b *builder) unloadModel() {
	if !b.coder.loaded() {
		return
	}
	if err := b.coder.unload(); err != nil {
		log.Printf("unloading the model: %v", err)
		return
	}
	log.Printf("the model is unloaded until the next build")
}

// conversation is what the coder is asked first: the app to build, or
// for a change, the change to make to the app's program as it is, which
// has every change made so far.
func conversation(ctx context.Context, job buildJob) ([]llama.Message, error) {
	s := job.space
	if job.change == "" {
		return buildConversation(s.request), nil
	}
	cur := s.current.Load()
	if cur == nil {
		return nil, errors.New("the app has not been built yet")
	}
	tables, err := s.tables(ctx)
	if err != nil {
		return nil, err
	}
	return changeConversation(cur.Program["page.jsx"], job.change, tables), nil
}

// buildConversation asks the coder for an app.
func buildConversation(request string) []llama.Message {
	return []llama.Message{
		{Role: "system", Content: buildPrompt()},
		{Role: "user", Content: "Build this app: " + request},
	}
}

// changeConversation asks the coder to change the app whose page is
// page, and whose database has the tables that tables creates ("" for
// none).
func changeConversation(page, change, tables string) []llama.Message {
	ask := "Change the app: " + change +
		"\nKeep everything else the app does. Reply with the whole changed app/page.jsx in one ```jsx block."
	if strings.TrimSpace(tables) != "" {
		ask += "\nThe database /data/app.db has these tables, with data that must be kept:\n" + tables
	}
	return []llama.Message{
		{Role: "system", Content: changePrompt(page)},
		{Role: "user", Content: ask},
	}
}

// tablesScript prints the statements that made the tables of the app's
// database, or nothing when it has none. It opens the database
// read-only.
const tablesScript = `const fs = require("node:fs");
if (fs.existsSync("/data/app.db")) {
  const { DatabaseSync } = require("node:sqlite");
  const db = new DatabaseSync("/data/app.db", { readOnly: true });
  for (const row of db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all()) console.log(row.sql + ";");
}`

// tables is what tablesScript prints, in a machine booted with the last
// generation's data: the app is not woken, nor its program built.
func (s *space) tables(ctx context.Context) (string, error) {
	s.mu.Lock()
	data, err := s.openDataLocked()
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	vm, err := bootWithData(ctx, s.rt.config(), data)
	if err != nil {
		return "", err
	}
	res, err := vm.Exec(ctx, "node", "-e", tablesScript)
	if err := errors.Join(err, vm.Close()); err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("reading the tables of the app's database: %s", res.Stderr)
	}
	return res.Stdout, nil
}
