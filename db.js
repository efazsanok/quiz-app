const Database = require('better-sqlite3');
const db = new Database('quiz.db');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, password TEXT, role TEXT CHECK(role IN('student','teacher','admin')));
CREATE TABLE IF NOT EXISTS quizzes(id INTEGER PRIMARY KEY, title TEXT, time_limit_minutes INTEGER, published INTEGER DEFAULT 0, teacher_id INTEGER REFERENCES users(id));
CREATE TABLE IF NOT EXISTS questions(id INTEGER PRIMARY KEY, quiz_id INTEGER REFERENCES quizzes(id) ON DELETE CASCADE, text TEXT, o1 TEXT, o2 TEXT, o3 TEXT, o4 TEXT, correct_option INTEGER CHECK(correct_option BETWEEN 1 AND 4));
CREATE TABLE IF NOT EXISTS attempts(id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), quiz_id INTEGER REFERENCES quizzes(id) ON DELETE CASCADE, started_at INTEGER, submitted_at INTEGER, score INTEGER, order_json TEXT, UNIQUE(user_id,quiz_id));
CREATE TABLE IF NOT EXISTS answers(id INTEGER PRIMARY KEY, attempt_id INTEGER REFERENCES attempts(id) ON DELETE CASCADE, question_id INTEGER, selected_option INTEGER);
`);
module.exports = db;
