const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { initDb } = require('./db');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = 'super-secret-security-key-102'; // In production, use environment variables

// Middleware
app.use(helmet()); // Sets various HTTP headers for security
app.use(cors({ 
    origin: ['http://localhost:5173', 'http://localhost:5174'], 
    credentials: true 
}));
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));
app.use(cookieParser());

// Rate Limiting to prevent brute-force attacks
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 10, // Limit each IP to 10 login requests per windowMs
    message: 'Too many login attempts, please try again after 15 minutes'
});

let db;

// Authentication Middleware
const authenticateToken = (req, res, next) => {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ error: 'Access denied. No token provided.' });

    try {
        const verified = jwt.verify(token, JWT_SECRET);
        req.user = verified;
        next();
    } catch (err) {
        res.status(400).json({ error: 'Invalid token' });
    }
};

// --- Routes ---

// 1. User Registration
app.post('/api/auth/register', async (req, res) => {
    const { username, authKey, salt } = req.body;
    if (!username || !authKey || !salt) return res.status(400).json({ error: 'Missing fields' });

    try {
        const hashedAuthKey = await bcrypt.hash(authKey, 10);
        await db.run('INSERT INTO users (username, auth_key_hash, salt) VALUES (?, ?, ?)', [username, hashedAuthKey, salt]);
        res.status(201).json({ message: 'User registered successfully' });
    } catch (err) {
        if (err.message.includes('UNIQUE constraint failed')) {
            return res.status(400).json({ error: 'Username already exists' });
        }
        res.status(500).json({ error: 'Database error' });
    }
});

// 2. User Login
app.post('/api/auth/login', loginLimiter, async (req, res) => {
    const { username, authKey } = req.body;
    try {
        const user = await db.get('SELECT * FROM users WHERE username = ?', [username]);
        if (!user) return res.status(400).json({ error: 'User not found' });

        const validPass = await bcrypt.compare(authKey, user.auth_key_hash);
        if (!validPass) return res.status(400).json({ error: 'Invalid password' });

        const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '1h' });
        
        // Secure Cookie (In production, use secure: true for HTTPS)
        res.cookie('token', token, { httpOnly: true, sameSite: 'strict' });
        res.json({ message: 'Logged in', salt: user.salt });
    } catch (err) {
        res.status(500).json({ error: 'Login error' });
    }
});

app.post('/api/auth/logout', (req, res) => {
    res.clearCookie('token');
    res.json({ message: 'Logged out' });
});

// Helper to get salt for login page prefix
app.get('/api/auth/salt/:username', async (req, res) => {
    const user = await db.get('SELECT salt FROM users WHERE username = ?', [req.params.username]);
    if (user) res.json({ salt: user.salt });
    else res.status(404).json({ error: 'User not found' });
});

// 3. File Upload (Encrypted Blobs)
app.post('/api/files/upload', authenticateToken, async (req, res) => {
    const { filename, encryptedData, encryptedKey, iv, authTag, fileHash } = req.body;
    
    try {
        await db.run(
            'INSERT INTO files (user_id, filename, encrypted_data, encrypted_key, iv, auth_tag, file_hash) VALUES (?, ?, ?, ?, ?, ?, ?)',
            [req.user.id, filename, encryptedData, encryptedKey, iv, authTag, fileHash]
        );
        res.json({ message: 'File uploaded successfully' });
    } catch (err) {
        res.status(500).json({ error: 'Upload failed' });
    }
});

// 4. File List
app.get('/api/files/list', authenticateToken, async (req, res) => {
    try {
        const files = await db.all('SELECT id, filename, upload_date FROM files WHERE user_id = ?', [req.user.id]);
        res.json(files);
    } catch (err) {
        res.status(500).json({ error: 'Failed to fetch files' });
    }
});

// 5. File Download
app.get('/api/files/download/:id', authenticateToken, async (req, res) => {
    try {
        const file = await db.get('SELECT * FROM files WHERE id = ? AND user_id = ?', [req.params.id, req.user.id]);
        if (!file) return res.status(404).json({ error: 'File not found' });
        res.json(file);
    } catch (err) {
        res.status(500).json({ error: 'Download failed' });
    }
});

// Start Server
initDb().then(database => {
    db = database;
    app.listen(PORT, () => {
        console.log(`Server running on http://localhost:${PORT}`);
    });
});
