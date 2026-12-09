const express = require('express'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'), db = require('./db');
const app = express();
app.use(express.json());
const SECRET = process.env.JWT_SECRET || 'se331-team5-quiz-secret';

// ---------- middleware (F2) ----------
function auth(req, res, next) {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = jwt.verify(t, SECRET);
    next();
  } catch (e) {
    res.status(401).json({ error: 'Not logged in or session expired' });
  }
}
const role = (...r) => (req, res, next) => r.includes(req.user.role) ? next() : res.status(403).json({ error: 'Forbidden' });
const teacher = [auth, role('teacher', 'admin')];

// ---------- F1: register & login ----------
app.post('/api/signup', (req, res) => {
  const { name, email, password, role: r } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Missing fields' });
  if (!['student', 'teacher'].includes(r)) return res.status(400).json({ error: 'Role must be student or teacher' });
  try {
    db.prepare('INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)').run(name, email, bcrypt.hashSync(password, 10), r);
    res.status(201).json({ message: 'Registered' });
  } catch (e) {
    res.status(409).json({ error: 'Email already used' });
  }
});

app.post('/api/login', (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(req.body.email || '');
  if (!u || !bcrypt.compareSync(req.body.password || '', u.password)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  const token = jwt.sign({ id: u.id, role: u.role, name: u.name }, SECRET, { expiresIn: '30m' });
  res.json({ token, role: u.role });
});

// ---------- helpers ----------
const getQuiz = id => db.prepare('SELECT * FROM quizzes WHERE id=?').get(id);
const qCount = id => db.prepare('SELECT COUNT(*) c FROM questions WHERE quiz_id=?').get(id).c;
const attCount = id => db.prepare('SELECT COUNT(*) c FROM attempts WHERE quiz_id=?').get(id).c;

function ownQuiz(req, res) {
  const q = getQuiz(req.params.id);
  if (!q) { res.status(404).json({ error: 'Quiz not found' }); return null; }
  if (req.user.role !== 'admin' && q.teacher_id !== req.user.id) {
    res.status(403).json({ error: 'Not your quiz' });
    return null;
  }
  return q;
}

function validQuestion(b) {
  return b && b.text && Array.isArray(b.options) && b.options.length === 4 && b.options.every(o => o && String(o).trim())
    && Number.isInteger(b.correct_option) && b.correct_option >= 1 && b.correct_option <= 4;
}
const validTime = t => Number.isInteger(t) && t >= 10 && t <= 20;
const insQ = (qid, b) => db.prepare('INSERT INTO questions(quiz_id,text,o1,o2,o3,o4,correct_option) VALUES(?,?,?,?,?,?,?)')
  .run(qid, b.text, ...b.options, b.correct_option);
const locked = q => q.published && attCount(q.id) > 0; // F4

// ---------- F3: quiz & question management (Member 2) ----------
app.get('/api/quizzes', auth, (req, res) => {
  const r = req.user.role;
  const rows = r === 'student' ? db.prepare('SELECT id,title,time_limit_minutes FROM quizzes WHERE published=1').all()
    : r === 'teacher' ? db.prepare('SELECT * FROM quizzes WHERE teacher_id=?').all(req.user.id)
    : db.prepare('SELECT * FROM quizzes').all();
  res.json(rows);
});

app.post('/api/quizzes', teacher, (req, res) => {
  const { title, time_limit_minutes, questions = [] } = req.body;
  if (!title) return res.status(400).json({ error: 'Title required' });
  if (!validTime(time_limit_minutes)) return res.status(400).json({ error: 'Time limit must be 10-20 minutes' });
  if (!questions.every(validQuestion)) return res.status(400).json({ error: 'Each question needs text, 4 options, one correct_option (1-4)' });
  const id = db.transaction(() => {
    const qid = db.prepare('INSERT INTO quizzes(title,time_limit_minutes,teacher_id) VALUES(?,?,?)').run(title, time_limit_minutes, req.user.id).lastInsertRowid;
    questions.forEach(q => insQ(qid, q));
    return qid;
  })();
  res.status(201).json({ id });
});

app.put('/api/quizzes/:id', teacher, (req, res) => {
  const q = ownQuiz(req, res); if (!q) return;
  const title = req.body.title ?? q.title, t = req.body.time_limit_minutes ?? q.time_limit_minutes;
  if (!validTime(t)) return res.status(400).json({ error: 'Time limit must be 10-20 minutes' });
  db.prepare('UPDATE quizzes SET title=?,time_limit_minutes=? WHERE id=?').run(title, t, q.id);
  res.json({ message: 'Updated' });
});

app.delete('/api/quizzes/:id', teacher, (req, res) => {
  const q = ownQuiz(req, res); if (!q) return;
  db.prepare('DELETE FROM quizzes WHERE id=?').run(q.id);
  res.json({ message: 'Deleted' });
});

app.get('/api/quizzes/:id/questions', teacher, (req, res) => {
  const q = ownQuiz(req, res); if (!q) return;
  res.json(db.prepare('SELECT * FROM questions WHERE quiz_id=?').all(q.id));
});

app.post('/api/quizzes/:id/questions', teacher, (req, res) => {
  const q = ownQuiz(req, res); if (!q) return;
  if (locked(q)) return res.status(403).json({ error: 'Published quiz already has attempts' });
  if (!validQuestion(req.body)) return res.status(400).json({ error: 'Need text, 4 options, correct_option 1-4' });
  res.status(201).json({ id: insQ(q.id, req.body).lastInsertRowid });
});

app.put('/api/quizzes/:id/questions/:qid', teacher, (req, res) => {
  const q = ownQuiz(req, res); if (!q) return;
  if (locked(q)) return res.status(403).json({ error: 'Published quiz already has attempts' }); // F4
  if (!validQuestion(req.body)) return res.status(400).json({ error: 'Need text, 4 options, correct_option 1-4' });
  const b = req.body;
  db.prepare('UPDATE questions SET text=?,o1=?,o2=?,o3=?,o4=?,correct_option=? WHERE id=? AND quiz_id=?')
    .run(b.text, ...b.options, b.correct_option, req.params.qid, q.id);
  res.json({ message: 'Updated' });
});

app.delete('/api/quizzes/:id/questions/:qid', teacher, (req, res) => {
  const q = ownQuiz(req, res); if (!q) return;
  if (locked(q)) return res.status(403).json({ error: 'Published quiz already has attempts' });
  db.prepare('DELETE FROM questions WHERE id=? AND quiz_id=?').run(req.params.qid, q.id);
  res.json({ message: 'Deleted' });
});

// ---------- F4: publish / unpublish (Member 2) ----------
app.post('/api/quizzes/:id/publish', teacher, (req, res) => {
  const q = ownQuiz(req, res); if (!q) return;
  if (qCount(q.id) < 3) return res.status(400).json({ error: 'Need at least 3 questions to publish' });
  db.prepare('UPDATE quizzes SET published=1 WHERE id=?').run(q.id);
  res.json({ message: 'Published' });
});

app.post('/api/quizzes/:id/unpublish', teacher, (req, res) => {
  const q = ownQuiz(req, res); if (!q) return;
  db.prepare('UPDATE quizzes SET published=0 WHERE id=?').run(q.id);
  res.json({ message: 'Unpublished' });
});

app.listen(3000, () => console.log('Server on http://localhost:3000'));
