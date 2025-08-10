// server.js
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// PostgreSQL connection
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// Auth middleware
const authenticateToken = (req, res, next) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.sendStatus(401);
  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
};

// Register
app.post('/register', async (req, res) => {
  const { name, email, password } = req.body;
  const hash = await bcrypt.hash(password, 10);
  try {
    const result = await pool.query(
      'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email',
      [name, email, hash]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(400).json({ error: 'Email already exists' });
  }
});

// Login
app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const result = await pool.query('SELECT * FROM users WHERE email=$1', [email]);
  const user = result.rows[0];
  if (!user) return res.status(400).json({ error: 'Invalid credentials' });
  const valid = await bcrypt.compare(password, user.password_hash);
  if (!valid) return res.status(400).json({ error: 'Invalid credentials' });
  const token = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET);
  res.json({ token });
});

// Get trending destinations
app.get('/destinations', async (req, res) => {
  const result = await pool.query('SELECT * FROM destinations ORDER BY popularity_score DESC');
  res.json(result.rows);
});

// Post to feed
app.post('/posts', authenticateToken, async (req, res) => {
  const { title, description, image_url, location } = req.body;
  const result = await pool.query(
    'INSERT INTO posts (user_id, title, description, image_url, location) VALUES ($1, $2, $3, $4, $5) RETURNING *',
    [req.user.id, title, description, image_url, location]
  );
  res.json(result.rows[0]);
});

// Get feed
app.get('/posts', async (req, res) => {
  const result = await pool.query(
    'SELECT posts.*, users.name AS author FROM posts JOIN users ON posts.user_id = users.id ORDER BY created_at DESC'
  );
  res.json(result.rows);
});

// Feedback
app.post('/feedback', authenticateToken, async (req, res) => {
  const { destination_id, rating, comments } = req.body;
  const result = await pool.query(
    'INSERT INTO feedback (user_id, destination_id, rating, comments) VALUES ($1, $2, $3, $4) RETURNING *',
    [req.user.id, destination_id, rating, comments]
  );
  res.json(result.rows[0]);
});

// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
