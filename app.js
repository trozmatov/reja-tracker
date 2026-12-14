const path = require("path");
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const sqlite3 = require("sqlite3").verbose();

const app = express();
const PORT = process.env.PORT || 3001;
const DB_PATH = path.join(__dirname, "reja.db");

app.use(express.json());
app.use(
    session({
        secret: "reja-tracker-secret-key",
        resave: false,
        saveUninitialized: false,
        cookie: { maxAge: 7 * 24 * 60 * 60 * 1000 }
    })
);
app.use(express.static(path.join(__dirname, "public")));

const db = new sqlite3.Database(DB_PATH, (err) => {
    if (err) {
        console.error("SQLite xatosi:", err.message);
        process.exit(1);
    }
    db.serialize(() => {
        db.run(`
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        `);
        db.run(`
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'daily',
                remind_at TEXT,
                done INTEGER NOT NULL DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        `);
    });
});

function requireAuth(req, res, next) {
    if (!req.session.user) return res.status(401).json({ error: "Tizimga kiring" });
    next();
}

app.get("/api/me", (req, res) => {
    res.json({ user: req.session.user || null });
});

app.post("/api/register", (req, res) => {
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");
    if (username.length < 2 || password.length < 4) {
        return res.status(400).json({ error: "Login kamida 2 ta, parol kamida 4 ta belgi bo'lsin" });
    }
    const hash = bcrypt.hashSync(password, 10);
    db.run("INSERT INTO users (username, password_hash) VALUES (?, ?)", [username, hash], function (err) {
        if (err) {
            if (err.message.includes("UNIQUE")) return res.status(409).json({ error: "Bu login band" });
            return res.status(500).json({ error: err.message });
        }
        req.session.user = { id: this.lastID, username };
        res.status(201).json({ user: req.session.user });
    });
});

app.post("/api/login", (req, res) => {
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");
    db.get("SELECT id, username, password_hash FROM users WHERE username = ?", [username], (err, user) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!user || !bcrypt.compareSync(password, user.password_hash)) {
            return res.status(401).json({ error: "Login yoki parol noto'g'ri" });
        }
        req.session.user = { id: user.id, username: user.username };
        res.json({ user: req.session.user });
    });
});

app.post("/api/logout", (req, res) => {
    req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/tasks", requireAuth, (req, res) => {
    const category = String(req.query.category || "daily");
    const sql = category === "all"
        ? "SELECT id, title, category, remind_at, done FROM tasks WHERE user_id = ? AND done = 0 AND remind_at IS NOT NULL ORDER BY id DESC"
        : "SELECT id, title, category, remind_at, done FROM tasks WHERE user_id = ? AND category = ? ORDER BY done ASC, id DESC";
    const params = category === "all" ? [req.session.user.id] : [req.session.user.id, category];
    db.all(sql, params, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ tasks: rows });
    });
});

app.post("/api/tasks", requireAuth, (req, res) => {
    const title = String(req.body?.title || "").trim();
    const category = ["daily", "monthly", "yearly"].includes(req.body?.category) ? req.body.category : "daily";
    const remindAt = req.body?.remindAt ? String(req.body.remindAt) : null;
    if (!title) return res.status(400).json({ error: "Reja matnini kiriting" });

    db.run(
        "INSERT INTO tasks (user_id, title, category, remind_at) VALUES (?, ?, ?, ?)",
        [req.session.user.id, title, category, remindAt],
        function (err) {
            if (err) return res.status(500).json({ error: err.message });
            res.status(201).json({ id: this.lastID, title, category, remind_at: remindAt, done: 0 });
        }
    );
});

app.patch("/api/tasks/:id", requireAuth, (req, res) => {
    const done = req.body?.done ? 1 : 0;
    db.run(
        "UPDATE tasks SET done = ? WHERE id = ? AND user_id = ?",
        [done, req.params.id, req.session.user.id],
        function (err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ ok: true });
        }
    );
});

app.delete("/api/tasks/:id", requireAuth, (req, res) => {
    db.run("DELETE FROM tasks WHERE id = ? AND user_id = ?", [req.params.id, req.session.user.id], function (err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ ok: true });
    });
});

app.listen(PORT, () => {
    console.log(`Reja Tracker server ishga tushdi: http://localhost:${PORT}`);
});
