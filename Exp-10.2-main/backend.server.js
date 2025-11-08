const express = require('express')
const jwt = require('jsonwebtoken')
const bcrypt = require('bcrypt')
const sqlite3 = require('sqlite3').verbose()
const { open } = require('sqlite')

const SECRET = 'secret'
const app = express()
app.use(express.json())

let db
;(async () => {
  db = await open({ filename: './blog.db', driver: sqlite3.Database })
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
    CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, body TEXT);
    CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY, post_id INTEGER, user_id INTEGER, body TEXT);
  `)
})()

function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1]
  if (!token) return res.status(401).send('No token')
  try {
    req.user = jwt.verify(token, SECRET)
    next()
  } catch {
    res.status(401).send('Invalid token')
  }
}

app.post('/register', async (req, res) => {
  const { username, password } = req.body
  const hash = await bcrypt.hash(password, 10)
  try {
    await db.run('INSERT INTO users (username,password) VALUES (?,?)', [username, hash])
    res.send('User registered')
  } catch {
    res.status(400).send('Username taken')
  }
})

app.post('/login', async (req, res) => {
  const { username, password } = req.body
  const u = await db.get('SELECT * FROM users WHERE username=?', username)
  if (!u) return res.status(400).send('Invalid user')
  const ok = await bcrypt.compare(password, u.password)
  if (!ok) return res.status(400).send('Wrong password')
  const token = jwt.sign({ id: u.id, username: u.username }, SECRET)
  res.json({ token })
})

app.post('/posts', auth, async (req, res) => {
  const { title, body } = req.body
  await db.run('INSERT INTO posts (user_id,title,body) VALUES (?,?,?)', [req.user.id, title, body])
  res.send('Post added')
})

app.get('/posts', async (req, res) => {
  const posts = await db.all('SELECT * FROM posts')
  res.json(posts)
})

app.post('/comments', auth, async (req, res) => {
  const { post_id, body } = req.body
  await db.run('INSERT INTO comments (post_id,user_id,body) VALUES (?,?,?)', [post_id, req.user.id, body])
  res.send('Comment added')
})

app.get('/comments/:post_id', async (req, res) => {
  const c = await db.all('SELECT * FROM comments WHERE post_id=?', req.params.post_id)
  res.json(c)
})

app.listen(3000, () => console.log('Server running on http://localhost:3000'))
