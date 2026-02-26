const express = require('express');
const bodyParser = require('body-parser');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
app.use(bodyParser.json());

// MySQL Connection
const db = mysql.createConnection({
    host: '127.0.0.1',
    user: 'root',
    password: '1234',
    database: 'login_system'
});

db.connect(err => {
    if (err) throw err;
    console.log('Database connected!');
});

// REGISTER
app.post('/register', (req, res) => {
    const { username, password, email } = req.body;
    const hashedPassword = bcrypt.hashSync(password, 10);

    db.query('INSERT INTO users (username, password, email) VALUES (?, ?, ?)', 
        [username, hashedPassword, email], 
        (err) => {
            if (err) {
                if (err.code === 'ER_DUP_ENTRY') return res.status(400).send('Username or email already exists');
                return res.status(500).send('Database error');
            }
            res.send('Registration successful!');
        }
    );
});

// LOGIN
app.post('/login', (req, res) => {
    const { username, password } = req.body;

    db.query('SELECT * FROM users WHERE username = ?', [username], (err, results) => {
        if (err) return res.status(500).send('Database error');
        if (results.length === 0) return res.status(404).send('User not found');

        const user = results[0];
        if (!bcrypt.compareSync(password, user.password)) {
            return res.status(401).send('Incorrect password');
        }

        // Create JWT
        const token = jwt.sign({ id: user.id, username: user.username }, process.env.JWT_SECRET, {
            expiresIn: '1h'
        });

        res.json({ message: 'Login successful!', token });
    });
});

// PROTECTED ROUTE EXAMPLE
app.get('/dashboard', (req, res) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token){
        return res.status(401).send('Token missing');
    }

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).send('Invalid token');
        }
        res.send(`Welcome to your dashboard, ${user.username}!`);
    });
});

// Get local IP
const os = require('os');
const networkInterfaces = os.networkInterfaces();
const localIp = Object.values(networkInterfaces)
    .flat()
    .find(iface => iface.family === 'IPv4' && !iface.internal)
    ?.address || 'localhost';

const PORT = process.env.PORT || 8080;

// Make the server listen on all network interfaces
app.listen(8080, '127.0.0.1', () => {
    console.log(`Server running on:`);
    console.log(`- Local: http://localhost:${8080}`);
    console.log(`- Network: http://${localIp}:${8080}`);
    console.log(`- Phone access: Use the Network URL above from other devices`);

});