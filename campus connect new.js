const express = require('express');
const jwt = require('jsonwebtoken');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');
const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET || 'campus_connect_secret_key_2024';

// REGISTER
router.post('/register', (req, res) => {
    try {
        const { name, email, password, role, department, year, register_number, batch, section, faculty_advisor } = req.body;

        if (!name || !email || !password || !role) {
            return res.status(400).json({ error: 'All fields are required.' });
        }

        // Email validation for students
        if (role === 'student' && !email.toLowerCase().endsWith('@klu.ac.in')) {
            return res.status(400).json({ error: 'Students must use their @klu.ac.in email address.' });
        }

        // Check if user exists
        const existing = db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase());
        if (existing) {
            return res.status(400).json({ error: 'An account with this email already exists.' });
        }

        const info = db.prepare(`
      INSERT INTO users (name, email, password, role, department, year, register_number, batch, section, faculty_advisor)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(name, email.toLowerCase(), password, role, department, year, register_number, batch, section, faculty_advisor);

        const user = { id: info.lastInsertRowid, name, email, role, department, year, register_number, batch, section, faculty_advisor };
        const token = jwt.sign({ id: user.id, email, role }, JWT_SECRET, { expiresIn: '7d' });

        res.status(201).json({ token, user });
    } catch (err) {
        console.error('Registration Error:', err);
        res.status(500).json({ error: 'Server error during registration.' });
    }
});

// LOGIN
router.post('/login', (req, res) => {
    try {
        const { email, password } = req.body;
        const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase());

        if (!user || user.password !== password) {
            return res.status(401).json({ error: 'Invalid email or password.' });
        }

        const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
        delete user.password;
        res.json({ token, user });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error during login.' });
    }
});

// GET ME
router.get('/me', requireAuth, (req, res) => {
    try {
        const user = db.prepare('SELECT id, name, email, role, department, year, register_number, batch, section, faculty_advisor FROM users WHERE id = ?').get(req.user.id);
        if (!user) return res.status(404).json({ error: 'User not found.' });
        res.json({ user });
    } catch (err) {
        res.status(500).json({ error: 'Failed to fetch profile.' });
    }
});

module.exports = router;
