package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"

	llama "github.com/goccy/go-llama"
)

// coder writes the program of an app with a language model that runs in
// this process, outside every machine: go-llama, llama.cpp translated to
// Go.
type coder struct {
	mu    sync.Mutex
	inst  *llama.Llama
	model *llama.Model
	lctx  *llama.Context
}

// openCoder loads the GGUF model at path. The engine sees the model's
// directory and nothing else of the host.
func openCoder(path string) (*coder, error) {
	inst, err := llama.New(llama.WithPreopenDir(filepath.Dir(path)))
	if err != nil {
		return nil, err
	}
	model, err := inst.LoadModel(filepath.Base(path))
	if err != nil {
		return nil, errors.Join(err, inst.Close())
	}
	lctx, err := model.NewContext(llama.ContextParams{NCtx: 16384})
	if err != nil {
		return nil, errors.Join(err, model.Close(), inst.Close())
	}
	return &coder{inst: inst, model: model, lctx: lctx}, nil
}

func (c *coder) Close() error {
	return errors.Join(c.lctx.Close(), c.model.Close(), c.inst.Close())
}

// write asks the model for a program: the reply to a conversation
// whose turns are the user's requests (an app to build, a program to fix
// or to change) and the programs the model wrote. Seed varies the
// sampling between attempts. Each piece of text is passed to onPiece as
// the model produces it.
func (c *coder) write(ctx context.Context, conversation []llama.Message, seed uint32, onPiece func(string)) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	messages := append([]llama.Message{{Role: "system", Content: systemPrompt}}, conversation...)
	prompt, err := c.model.ApplyChatTemplate(messages, "", true)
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
	program, ok := pythonBlock(res.Text)
	if !ok {
		return "", fmt.Errorf("the model wrote no ```python block (it stopped: %s)", res.Reason)
	}
	return program, nil
}

// pythonBlock is the program of the first fenced code block of a
// model's reply. The reply is text in Markdown's form, which the model,
// not this program, decides; a block left open, as when the token budget
// ran out, is no program.
func pythonBlock(reply string) (string, bool) {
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

// systemPrompt tells the model what an app of this runtime is, with an
// example to start from: a small model follows an example far more
// reliably than a description.
const systemPrompt = `You write small web apps. Each app is ONE Python 3.13 program that uses only the standard library.

Rules:
- Serve HTTP with http.server on 0.0.0.0 port 8000.
- GET / returns the whole user interface: one HTML page with its CSS and JavaScript inline. The page talks to the program's JSON API under /api/ with fetch.
- Keep every piece of data in the SQLite database /data/app.db (the directory exists). Create the tables with CREATE TABLE IF NOT EXISTS when the program starts.
- GET requests must never change data. Change data only in POST, PUT, PATCH and DELETE.
- Reply with the whole program in one ` + "```python" + ` block and nothing else.

Here is an example app, a reading list. Start from it and change it into the app the user asks for:

` + "```python\n" + exampleApp + "```"

// exampleApp is the app the model is shown, and the app the tests run.
const exampleApp = `import json
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer

DB = sqlite3.connect("/data/app.db")
DB.execute("CREATE TABLE IF NOT EXISTS books (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, pages INTEGER NOT NULL DEFAULT 0, read INTEGER NOT NULL DEFAULT 0)")
DB.commit()

PAGE = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Reading list</title>
<style>
body { font-family: sans-serif; max-width: 40em; margin: 2em auto; }
li { margin: 0.3em 0; }
.read { color: gray; text-decoration: line-through; }
</style>
</head>
<body>
<h1>Reading list</h1>
<form id="add">
  <input id="title" placeholder="Title" required>
  <input id="pages" type="number" min="0" placeholder="Pages" required>
  <button>Add</button>
</form>
<p id="summary"></p>
<ul id="list"></ul>
<script>
async function change(id, fields) {
  await fetch("/api/books/" + id, {
    method: "PUT",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(fields),
  });
  load();
}
async function load() {
  const books = await (await fetch("/api/books")).json();
  const list = document.getElementById("list");
  list.innerHTML = "";
  let read = 0, pages = 0;
  for (const book of books) {
    if (book.read) read++;
    pages += book.pages;
    const li = document.createElement("li");
    const done = document.createElement("input");
    done.type = "checkbox";
    done.checked = book.read;
    done.onchange = () => change(book.id, {read: done.checked});
    li.appendChild(done);
    const label = document.createElement("span");
    label.textContent = " " + book.title + " (" + book.pages + " pages) ";
    if (book.read) label.className = "read";
    li.appendChild(label);
    const rename = document.createElement("button");
    rename.textContent = "Rename";
    rename.onclick = () => {
      const title = prompt("Title", book.title);
      if (title) change(book.id, {title: title});
    };
    li.appendChild(rename);
    const remove = document.createElement("button");
    remove.textContent = "Delete";
    remove.onclick = async () => {
      await fetch("/api/books/" + book.id, {method: "DELETE"});
      load();
    };
    li.appendChild(remove);
    list.appendChild(li);
  }
  document.getElementById("summary").textContent =
    books.length + " books, " + read + " read, " + pages + " pages in all";
}
document.getElementById("add").onsubmit = async (event) => {
  event.preventDefault();
  const title = document.getElementById("title");
  const pages = document.getElementById("pages");
  await fetch("/api/books", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({title: title.value, pages: Number(pages.value)}),
  });
  title.value = "";
  pages.value = "";
  load();
};
load();
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body, content_type="application/json"):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length) or b"{}")

    def do_GET(self):
        if self.path == "/":
            return self.reply(200, PAGE, "text/html; charset=utf-8")
        if self.path == "/api/books":
            rows = DB.execute("SELECT id, title, pages, read FROM books ORDER BY id").fetchall()
            return self.reply(200, [{"id": r[0], "title": r[1], "pages": r[2], "read": bool(r[3])} for r in rows])
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/api/books":
            book = self.read_json()
            cursor = DB.execute("INSERT INTO books (title, pages) VALUES (?, ?)", (book.get("title", ""), int(book.get("pages", 0))))
            DB.commit()
            return self.reply(201, {"id": cursor.lastrowid})
        self.reply(404, {"error": "not found"})

    def do_PUT(self):
        if self.path.startswith("/api/books/"):
            book_id = int(self.path.split("/")[-1])
            changes = self.read_json()
            # Change only the fields the request sends: the others keep their values.
            for column in ("title", "pages", "read"):
                if column in changes:
                    DB.execute(f"UPDATE books SET {column} = ? WHERE id = ?", (changes[column], book_id))
            DB.commit()
            return self.reply(200, {})
        self.reply(404, {"error": "not found"})

    def do_DELETE(self):
        if self.path.startswith("/api/books/"):
            DB.execute("DELETE FROM books WHERE id = ?", (int(self.path.split("/")[-1]),))
            DB.commit()
            return self.reply(200, {})
        self.reply(404, {"error": "not found"})


HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
`
