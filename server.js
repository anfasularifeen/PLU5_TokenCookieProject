require('dotenv').config();
const express = require('express');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(cookieParser());

/* ------------------- CONFIG ------------------- */
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_key_change_me';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';
const COOKIE_NAME = process.env.COOKIE_NAME || 'auth_token';
const NODE_ENV = process.env.NODE_ENV || 'development';
const COOKIE_SECURE = NODE_ENV === 'production'; // only HTTPS in production
const SALT_ROUNDS = 10;

/* ------------------- IN-MEMORY DATA ------------------- */
const users = [
  // Passwords will be hashed automatically at startup
  { id: 1, email: 'admin@test.com', password: 'AdminPass123!', firstName: 'Admin', role: 'admin' },
  { id: 2, email: 'user@test.com', password: 'UserPass123!', firstName: 'User', role: 'user' }
];

const tasks = [
  { id: 1, userId: 1, title: 'Admin Task', description: 'Admin only task', completed: false, createdAt: new Date().toISOString() },
  { id: 2, userId: 2, title: 'User Task', description: 'Regular user task', completed: false, createdAt: new Date().toISOString() }
];

/* ------------------- HELPERS ------------------- */
function signToken(user) {
  const payload = { id: user.id, email: user.email, firstName: user.firstName, role: user.role };
  return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
}

function authenticateToken(req, res, next) {
  const token = req.cookies[COOKIE_NAME];
  if (!token) return res.status(401).json({ error: 'No token provided' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(401).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
    if (req.user.role !== role) return res.status(403).json({ error: 'Forbidden: insufficient role' });
    next();
  };
}

/* ------------------- AUTH ROUTES ------------------- */
app.get('/', (req, res) => res.json({ message: 'Task Manager API with JWT + Cookies' }));

// Register new user
app.post('/register', async (req, res) => {
  const { email, password, firstName } = req.body;
  if (!email || !password || !firstName) {
    return res.status(400).json({ error: 'email, password, firstName required' });
  }

  const existing = users.find(u => u.email === email.toLowerCase());
  if (existing) return res.status(409).json({ error: 'User already exists' });

  const hashed = await bcrypt.hash(password, SALT_ROUNDS);
  const newUser = {
    id: users.length + 1,
    email: email.toLowerCase(),
    password: hashed,
    firstName,
    role: 'user'
  };
  users.push(newUser);
  const { password: _, ...safe } = newUser;
  res.status(201).json({ message: 'User registered', user: safe });
});

// Login user
app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'email and password required' });

  const user = users.find(u => u.email === email.toLowerCase());
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  const match = await bcrypt.compare(password, user.password);
  if (!match) return res.status(401).json({ error: 'Invalid credentials' });

  const token = signToken(user);
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    secure: COOKIE_SECURE,
    sameSite: 'lax',
    maxAge: 1000 * 60 * 60 // 1 hour
  });
  res.json({ message: 'Logged in successfully' });
});

// Logout
app.post('/logout', (req, res) => {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    secure: COOKIE_SECURE,
    sameSite: 'lax'
  });
  res.json({ message: 'Logged out' });
});

/* ------------------- PROTECTED ROUTES ------------------- */
app.get('/profile', authenticateToken, (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  const { password, ...safe } = user;
  res.json({ user: safe });
});

/* ------------------- TASK ROUTES ------------------- */
app.get('/tasks', authenticateToken, (req, res) => {
  const userTasks = tasks.filter(t => t.userId === req.user.id);
  res.json({ tasks: userTasks });
});

app.post('/tasks', authenticateToken, (req, res) => {
  const { title, description } = req.body;
  if (!title) return res.status(400).json({ error: 'title is required' });

  const newTask = {
    id: tasks.length ? tasks[tasks.length - 1].id + 1 : 1,
    userId: req.user.id,
    title,
    description: description || '',
    completed: false,
    createdAt: new Date().toISOString()
  };
  tasks.push(newTask);
  res.status(201).json({ task: newTask });
});

app.delete('/tasks/:id', authenticateToken, (req, res) => {
  const taskId = Number(req.params.id);
  const index = tasks.findIndex(t => t.id === taskId);
  if (index === -1) return res.status(404).json({ error: 'Task not found' });

  const task = tasks[index];
  if (task.userId !== req.user.id) return res.status(403).json({ error: 'Cannot delete others tasks' });

  tasks.splice(index, 1);
  res.json({ message: 'Task deleted', task });
});

/* ------------------- ADMIN ROUTES ------------------- */
app.get('/admin/users', authenticateToken, requireRole('admin'), (req, res) => {
  const safeUsers = users.map(({ password, ...rest }) => rest);
  res.json({ users: safeUsers });
});

app.get('/admin/tasks', authenticateToken, requireRole('admin'), (req, res) => {
  res.json({ tasks });
});

/* ------------------- START SERVER ------------------- */
async function hashSeedPasswords() {
  // hash seeded passwords once at startup
  for (const u of users) {
    if (!u.password.startsWith('$2b$')) {
      u.password = await bcrypt.hash(u.password, SALT_ROUNDS);
    }
  }
}

hashSeedPasswords().then(() => {
  app.listen(PORT, () => {
    console.log(`✅ Server running on http://localhost:${PORT}`);
    console.log('Seeded users:', users.map(u => ({ id: u.id, email: u.email, role: u.role })));
  });
});
