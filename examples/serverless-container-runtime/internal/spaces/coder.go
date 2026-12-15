package spaces

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	llama "github.com/goccy/go-llama"
)

// coder writes the program of an app with a language model that runs in
// this process, outside every machine: go-llama, llama.cpp translated to
// Go. The model is loaded only while apps are built: load brings it up,
// and unload gives back the memory of the engine, its weights and its
// context. go-llama keeps the loaded model as a file-backed
// copy-on-write image, which the system may reclaim, and from which the
// next load starts.
//
// Only the builder's goroutine uses a coder.
type coder struct {
	path  string
	inst  *llama.Llama
	model *llama.Model
	lctx  *llama.Context // nil while the model is not loaded
}

// newCoder is a coder of the GGUF model at path, not loaded yet.
func newCoder(path string) (*coder, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	return &coder{path: path}, nil
}

func (c *coder) loaded() bool { return c.lctx != nil }

// load loads the model. The engine sees the model's directory and
// nothing else of the host.
func (c *coder) load() error {
	inst, err := llama.New(llama.WithPreopenDir(filepath.Dir(c.path)))
	if err != nil {
		return err
	}
	model, err := inst.LoadModel(filepath.Base(c.path))
	if err != nil {
		return errors.Join(err, inst.Close())
	}
	lctx, err := model.NewContext(llama.ContextParams{NCtx: 16384})
	if err != nil {
		return errors.Join(err, model.Close(), inst.Close())
	}
	c.inst, c.model, c.lctx = inst, model, lctx
	return nil
}

// unload releases the model, if it is loaded.
func (c *coder) unload() error {
	if !c.loaded() {
		return nil
	}
	err := errors.Join(c.lctx.Close(), c.model.Close(), c.inst.Close())
	c.inst, c.model, c.lctx = nil, nil, nil
	return err
}

// write asks the loaded model for a program: the reply to a conversation
// that starts with the instructions (buildPrompt or changePrompt), whose
// turns are the user's requests (an app to build, a change to make, a
// program to fix) and the programs the model wrote. Seed varies the
// sampling between attempts. Each piece of text is passed to onPiece as
// the model produces it.
func (c *coder) write(ctx context.Context, conversation []llama.Message, seed uint32, onPiece func(string)) (string, error) {
	if !c.loaded() {
		return "", errors.New("the model is not loaded")
	}
	prompt, err := c.model.ApplyChatTemplate(conversation, "", true)
	if err != nil {
		return "", err
	}
	// Each request starts from an empty context.
	if err := c.lctx.Reset(); err != nil {
		return "", err
	}
	// Generation runs on this goroutine and cannot be cancelled from it;
	// Interrupt, from another, makes it return what it has.
	done, watched := make(chan struct{}), make(chan struct{})
	// The watcher has ended when write returns: no Interrupt reaches a
	// context closed after it.
	defer func() {
		close(done)
		<-watched
	}()
	go func() {
		defer close(watched)
		select {
		case <-ctx.Done():
			if err := c.lctx.Interrupt(); err != nil {
				log.Printf("interrupting the model: %v", err)
			}
		case <-done:
		}
	}()
	res, err := c.lctx.Stream(prompt, llama.Params{
		NPredict:      3000,
		Temperature:   0.2,
		TopP:          0.9,
		RepeatPenalty: 1.05,
		RepeatLastN:   128,
		Seed:          seed,
	}, onPiece)
	if err != nil {
		return "", err
	}
	if res.Interrupted {
		return "", ctx.Err()
	}
	program, ok := codeBlock(res.Text)
	if !ok {
		return "", fmt.Errorf("the model wrote no code block (it stopped: %s)", res.Reason)
	}
	return program, nil
}

// codeBlock is the program of the first fenced code block of a
// model's reply. The reply is text in Markdown's form, which the model,
// not this program, decides; a block left open, as when the token budget
// ran out, is no program.
func codeBlock(reply string) (string, bool) {
	_, rest, ok := strings.Cut(reply, "```")
	if !ok {
		return "", false
	}
	// The fence's line names the language, if anything.
	_, rest, ok = strings.Cut(rest, "\n")
	if !ok {
		return "", false
	}
	program, _, ok := strings.Cut(rest, "```")
	if !ok {
		return "", false
	}
	return strings.TrimSpace(program) + "\n", true
}

// rules tells the model what an app of this runtime is. The prompts
// add a file to start from: a small model follows a file far more
// reliably than a description.
const rules = `You write small web apps with Next.js 16 (App Router) and React 19. Each app is ONE file, app/page.jsx, in JavaScript (not TypeScript).

Rules:
- app/page.jsx is a server component: it reads the data and renders the whole page. Do not write "use client", and do not use useState, useEffect or onClick.
- Keep every piece of data in SQLite with node:sqlite (import { DatabaseSync } from "node:sqlite") in the database /data/app.db.
- Make each table with this function, table(name, columns); if the file below does not have it yet, add it after the line that opens the database:
` + tableFunction + `- To add a column, add it to the columns of table(...): table adds it to the table that exists, whose rows keep their data. A column that a table with rows gets this way needs a constant DEFAULT, such as '' or 0, and cannot be UNIQUE.
- In SQL, SUM, AVG, MIN and MAX give NULL when there are no rows: write COALESCE(SUM(amount), 0), so that an empty table gives 0.
- The Page function is async. It gets its data with await, from functions that read the database, as the file below does.
- Change data only in server actions: async functions that start with "use server", given to <form action={...}>, which end with revalidatePath("/"). Pass ids in <input type="hidden">. Never call a server action yourself.
- Use no package but next and react. Write the styles inline with style={{ ... }}.
- Keep export const dynamic = "force-dynamic".
- Reply with the whole file in one ` + "```jsx" + ` block and nothing else.`

// buildPrompt is the instructions to build an app: the rules, and an
// example app to change into the one asked for.
func buildPrompt() string {
	return rules + "\n\nHere is an example app, a reading list. Start from it and change it into the app the user asks for:\n\n```jsx\n" + examplePage + "```"
}

// changePrompt is the instructions to change the app whose file is
// page: the rules, and that file. The example is not shown: a small
// model shown two files mixes them up, or writes the example back.
func changePrompt(page string) string {
	return rules + "\n\nHere is the app's file, app/page.jsx. Change it as the user asks, and keep everything else it does as it is:\n\n```jsx\n" + page + "```"
}

// tableFunction is the function that the pages make their tables with:
// it makes a table that is not there with every column, and adds to one
// that is the columns that it does not have yet, so that a change that
// adds a column keeps the rows the app has. It is in the rules, for a
// page that does not have it yet, and in the example page.
const tableFunction = `// table makes the table name with columns, or adds to the table that
// exists the columns that it does not have yet.
function table(name, columns) {
  const definitions = Object.entries(columns).map(([column, type]) => column + " " + type);
  db.exec("CREATE TABLE IF NOT EXISTS " + name + " (id INTEGER PRIMARY KEY AUTOINCREMENT, " + definitions.join(", ") + ")");
  const have = db.prepare("PRAGMA table_info(" + name + ")").all().map((column) => column.name);
  for (const [column, type] of Object.entries(columns)) {
    if (!have.includes(column)) db.exec("ALTER TABLE " + name + " ADD COLUMN " + column + " " + type);
  }
}
`

// examplePage is the page the model is shown, and the app the tests run.
const examplePage = `import { DatabaseSync } from "node:sqlite";
import { revalidatePath } from "next/cache";

export const dynamic = "force-dynamic";

const db = new DatabaseSync("/data/app.db");

` + tableFunction + `
table("books", { title: "TEXT NOT NULL DEFAULT ''", pages: "INTEGER NOT NULL DEFAULT 0", read: "INTEGER NOT NULL DEFAULT 0" });

async function addBook(formData) {
  "use server";
  db.prepare("INSERT INTO books (title, pages) VALUES (?, ?)").run(String(formData.get("title")), Number(formData.get("pages")) || 0);
  revalidatePath("/");
}

async function toggleRead(formData) {
  "use server";
  db.prepare("UPDATE books SET read = 1 - read WHERE id = ?").run(Number(formData.get("id")));
  revalidatePath("/");
}

async function renameBook(formData) {
  "use server";
  db.prepare("UPDATE books SET title = ? WHERE id = ?").run(String(formData.get("title")), Number(formData.get("id")));
  revalidatePath("/");
}

async function deleteBook(formData) {
  "use server";
  db.prepare("DELETE FROM books WHERE id = ?").run(Number(formData.get("id")));
  revalidatePath("/");
}

function loadBooks() {
  return db.prepare("SELECT id, title, pages, read FROM books ORDER BY id").all();
}

export default async function Page() {
  const books = await loadBooks();
  const read = books.filter((book) => book.read).length;
  const pages = books.reduce((sum, book) => sum + book.pages, 0);
  return (
    <main style={{ fontFamily: "sans-serif", maxWidth: "40em", margin: "2em auto" }}>
      <h1>Reading list</h1>
      <form action={addBook}>
        <input name="title" placeholder="Title" required />{" "}
        <input name="pages" type="number" min="0" placeholder="Pages" required />{" "}
        <button>Add</button>
      </form>
      <p>{books.length} books, {read} read, {pages} pages in all</p>
      <ul>
        {books.map((book) => (
          <li key={book.id} style={{ margin: "0.4em 0" }}>
            <span style={{ textDecoration: book.read ? "line-through" : "none" }}>
              {book.title} ({book.pages} pages)
            </span>{" "}
            <form action={toggleRead} style={{ display: "inline" }}>
              <input type="hidden" name="id" value={book.id} />
              <button>{book.read ? "Mark unread" : "Mark read"}</button>
            </form>{" "}
            <form action={renameBook} style={{ display: "inline" }}>
              <input type="hidden" name="id" value={book.id} />
              <input name="title" defaultValue={book.title} required /> <button>Rename</button>
            </form>{" "}
            <form action={deleteBook} style={{ display: "inline" }}>
              <input type="hidden" name="id" value={book.id} />
              <button>Delete</button>
            </form>
          </li>
        ))}
      </ul>
    </main>
  );
}
`
