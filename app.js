const express = require('express');
const session = require('express-session');
const sqlite3 = require('sqlite3').verbose();
const bodyParser = require('body-parser');
const path = require('path');
const bcrypt = require('bcrypt');
const saltRounds = 10;

const app = express();
const db = new sqlite3.Database('./database/novelbase.db');

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(session({
    secret: 'your-secret-key',
    resave: false,
    saveUninitialized: true,
    cookie: { secure: false }
}));

// Serve static files
app.use(express.static(path.join(__dirname, 'public')));

// Initialize the database schema
db.serialize(() => {
    db.run(`
        CREATE TABLE IF NOT EXISTS Users (
            ID INTEGER PRIMARY KEY AUTOINCREMENT,
            Username TEXT UNIQUE NOT NULL,
            Password TEXT NOT NULL,
            Role TEXT DEFAULT 'user'
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS Genres (
            ID INTEGER PRIMARY KEY AUTOINCREMENT,
            Name TEXT UNIQUE NOT NULL
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS VisualNovels (
            ID INTEGER PRIMARY KEY,
            Title TEXT NOT NULL,
            Developer TEXT NOT NULL,
            ReleaseDate TEXT,
            Description TEXT,
            GenreID INTEGER,
            FOREIGN KEY (GenreID) REFERENCES Genres(ID)
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS Reviews (
            ID INTEGER PRIMARY KEY AUTOINCREMENT,
            UserID INTEGER NOT NULL,
            UserName TEXT NOT NULL,
            Rating INTEGER CHECK (Rating >= 1 AND Rating <= 5),
            Comment TEXT,
            VisualNovelID INTEGER NOT NULL,
            CreatedAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (UserID) REFERENCES Users(ID),
            FOREIGN KEY (VisualNovelID) REFERENCES VisualNovels(ID),
            UNIQUE(UserID, VisualNovelID)
        )
    `);

    // New table to track deleted IDs
    db.run(`
        CREATE TABLE IF NOT EXISTS DeletedIDs (
            ID INTEGER PRIMARY KEY
        )
    `);

    // Create admin user if not exists
    const adminPassword = 'admin123';
    bcrypt.hash(adminPassword, saltRounds, (err, hash) => {
        db.run(`
            INSERT OR IGNORE INTO Users (Username, Password, Role)
            VALUES (?, ?, ?)
        `, ['admin', hash, 'admin']);
    });

    console.log('Database schema initialized');
});

// Routes
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'index.html'));
});

app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'login.html'));
});

app.get('/register', (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'register.html'));
});

app.get('/admin', (req, res) => {
    if (req.session.user?.role === 'admin') {
        res.sendFile(path.join(__dirname, 'views', 'admin.html'));
    } else {
        res.status(403).send('Access denied');
    }
});

// User registration
app.post('/register', (req, res) => {
    const { username, password } = req.body;
    
    if (!username || !password) {
        return res.status(400).json({ error: 'Username and password are required' });
    }

    if (username.length < 3 || username.length > 20) {
        return res.status(400).json({ error: 'Username must be between 3-20 characters' });
    }

    if (password.length < 6) {
        return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }

    bcrypt.hash(password, saltRounds, (err, hash) => {
        if (err) {
            console.error('Error hashing password:', err);
            return res.status(500).json({ error: 'Error creating account' });
        }

        db.run(
            `INSERT INTO Users (Username, Password) VALUES (?, ?)`,
            [username, hash],
            function(err) {
                if (err) {
                    if (err.message.includes('UNIQUE constraint failed')) {
                        return res.status(400).json({ error: 'Username already exists' });
                    }
                    console.error('Error creating user:', err);
                    return res.status(500).json({ error: 'Error creating account' });
                }
                
                req.session.user = {
                    id: this.lastID,
                    username: username,
                    role: 'user'
                };
                res.json({ success: true, redirect: '/' });
            }
        );
    });
});

// Login route
app.post('/login', (req, res) => {
    const { username, password, isAdmin } = req.body;
    db.get('SELECT * FROM Users WHERE Username = ?', [username], (err, user) => {
        if (err || !user) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        if (isAdmin && user.Role !== 'admin') {
            return res.status(403).json({ error: 'Admin access denied' });
        }
        
        bcrypt.compare(password, user.Password, (err, result) => {
            if (result) {
                req.session.user = { 
                    id: user.ID,
                    username: user.Username, 
                    role: user.Role 
                };
                res.json({ 
                    success: true, 
                    redirect: user.Role === 'admin' ? '/admin' : '/' 
                });
            } else {
                res.status(401).json({ error: 'Invalid credentials' });
            }
        });
    });
});

// Session check route
app.get('/check-session', (req, res) => {
    if (req.session.user) {
        res.json(req.session.user);
    } else {
        res.status(401).json({ error: 'No active session' });
    }
});

// Logout route
app.post('/logout', (req, res) => {
    req.session.destroy(err => {
        if (err) {
            return res.status(500).json({ error: 'Error logging out' });
        }
        res.json({ success: true, redirect: '/' });
    });
});

// Genre routes
app.get('/genres', (req, res) => {
    db.all('SELECT * FROM Genres', (err, rows) => {
        if (err) {
            console.error('Error fetching genres:', err);
            return res.status(500).send('Error fetching genres');
        }
        res.json(rows);
    });
});

app.post('/add-genre', (req, res) => {
    if (req.session.user?.role !== 'admin') {
        return res.status(403).send('Access denied');
    }
    const { name } = req.body;
    db.run(
        `INSERT INTO Genres (Name) VALUES (?)`,
        [name],
        function(err) {
            if (err) {
                console.error('Error adding genre:', err);
                return res.status(500).send('Error adding genre');
            }
            res.send('Genre added successfully');
        }
    );
});

app.post('/delete-genre', (req, res) => {
    if (req.session.user?.role !== 'admin') {
        return res.status(403).send('Access denied');
    }
    const { id } = req.body;
    
    db.get('SELECT COUNT(*) as count FROM VisualNovels WHERE GenreID = ?', [id], (err, row) => {
        if (err) {
            console.error('Error checking genre usage:', err);
            return res.status(500).send('Error checking genre usage');
        }
        
        if (row.count > 0) {
            return res.status(400).send('Cannot delete genre: it is being used by one or more novels');
        }
        
        db.run('DELETE FROM Genres WHERE ID = ?', [id], function(err) {
            if (err) {
                console.error('Error deleting genre:', err);
                return res.status(500).send('Error deleting genre');
            }
            if (this.changes === 0) {
                return res.status(404).send('Genre not found');
            }
            res.send('Genre deleted successfully');
        });
    });
});

// Novel routes
app.post('/add-novel', (req, res) => {
    if (req.session.user?.role !== 'admin') {
        return res.status(403).send('Access denied');
    }
    const { title, developer, releaseDate, description, genreId } = req.body;
    
    // First try to get the smallest available deleted ID
    db.get('SELECT MIN(ID) as id FROM DeletedIDs', [], (err, row) => {
        if (err) {
            console.error('Error checking deleted IDs:', err);
            return insertNovel(null);
        }
        
        if (row && row.id) {
            // Use this deleted ID
            db.run('DELETE FROM DeletedIDs WHERE ID = ?', [row.id], function(err) {
                if (err) {
                    console.error('Error removing reused ID:', err);
                    return insertNovel(null);
                }
                insertNovel(row.id);
            });
        } else {
            // No deleted IDs available, use normal insertion
            insertNovel(null);
        }
    });
    
    function insertNovel(specificID) {
        const query = specificID ?
            `INSERT INTO VisualNovels (ID, Title, Developer, ReleaseDate, Description, GenreID) VALUES (?, ?, ?, ?, ?, ?)` :
            `INSERT INTO VisualNovels (Title, Developer, ReleaseDate, Description, GenreID) VALUES (?, ?, ?, ?, ?)`;
        
        const params = specificID ?
            [specificID, title, developer, releaseDate, description, genreId] :
            [title, developer, releaseDate, description, genreId];
        
        db.run(query, params, function(err) {
            if (err) {
                console.error('Error adding novel:', err);
                return res.status(500).send('Error adding novel');
            }
            res.send(`Novel added successfully with ID: ${specificID || this.lastID}`);
        });
    }
});

app.get('/novels', (req, res) => {
    const genreID = req.query.genre;
    let query = `SELECT v.*, g.Name as GenreName 
                 FROM VisualNovels v 
                 LEFT JOIN Genres g ON v.GenreID = g.ID`;
    const params = [];
    
    if (genreID) {
        query += ' WHERE v.GenreID = ?';
        params.push(genreID);
    }
    
    db.all(query, params, (err, rows) => {
        if (err) {
            console.error('Error fetching novels:', err);
            return res.status(500).send('Error fetching novels');
        }
        res.json(rows);
    });
});

app.get('/search-novels', (req, res) => {
    const searchTerm = req.query.term || '';
    const genreId = req.query.genre;
    
    let query = `
        SELECT v.*, g.Name as GenreName 
        FROM VisualNovels v 
        LEFT JOIN Genres g ON v.GenreID = g.ID
        WHERE (v.Title LIKE ? OR v.Developer LIKE ? OR v.Description LIKE ?)
    `;
    
    const params = [
        `%${searchTerm}%`, 
        `%${searchTerm}%`, 
        `%${searchTerm}%`
    ];
    
    if (genreId) {
        query += ' AND v.GenreID = ?';
        params.push(genreId);
    }
    
    db.all(query, params, (err, rows) => {
        if (err) {
            console.error('Error searching novels:', err);
            return res.status(500).send('Error searching novels');
        }
        res.json(rows);
    });
});

app.post('/update-novel', (req, res) => {
    if (req.session.user?.role !== 'admin') {
        return res.status(403).send('Access denied');
    }
    const { id, title, developer, releaseDate, description, genreId } = req.body;
    db.run(
        `UPDATE VisualNovels SET Title = ?, Developer = ?, ReleaseDate = ?, Description = ?, GenreID = ? WHERE ID = ?`,
        [title, developer, releaseDate, description, genreId, id],
        function(err) {
            if (err) {
                console.error('Error updating novel:', err);
                return res.status(500).send('Error updating novel');
            }
            res.send('Novel updated successfully');
        }
    );
});

app.get('/novel/:id', (req, res) => {
    const novelID = req.params.id;
    db.get(`
        SELECT v.*, g.Name as GenreName 
        FROM VisualNovels v 
        LEFT JOIN Genres g ON v.GenreID = g.ID 
        WHERE v.ID = ?
    `, [novelID], (err, novel) => {
        if (err || !novel) {
            console.error('Error fetching novel:', err);
            return res.status(500).send('Error fetching novel');
        }
        db.all(`
            SELECT UserName, Rating, Comment, CreatedAt 
            FROM Reviews 
            WHERE VisualNovelID = ?
            ORDER BY CreatedAt DESC
        `, [novelID], (err, reviews) => {
            if (err) {
                console.error('Error fetching reviews:', err);
                return res.status(500).send('Error fetching reviews');
            }
            res.json({ novel, reviews });
        });
    });
});

// DELETE novel route
app.delete('/novels/:id', (req, res) => {
    if (req.session.user?.role !== 'admin') {
        return res.status(403).json({ error: 'Access denied' });
    }

    const novelId = req.params.id;
    
    // First delete all reviews associated with this novel
    db.run('DELETE FROM Reviews WHERE VisualNovelID = ?', [novelId], function(err) {
        if (err) {
            console.error('Error deleting reviews:', err);
            return res.status(500).json({ error: 'Error deleting reviews' });
        }
        
        // Then delete the novel
        db.run('DELETE FROM VisualNovels WHERE ID = ?', [novelId], function(err) {
            if (err) {
                console.error('Error deleting novel:', err);
                return res.status(500).json({ error: 'Error deleting novel' });
            }
            
            if (this.changes === 0) {
                return res.status(404).json({ error: 'Novel not found' });
            }
            
            // Store the deleted ID for reuse
            db.run(
                'INSERT OR REPLACE INTO DeletedIDs (ID) VALUES (?)',
                [novelId],
                function(err) {
                    if (err) {
                        console.error('Error storing deleted ID:', err);
                        return res.status(500).json({ error: 'Error storing deleted ID' });
                    }
                    res.json({ 
                        success: true,
                        message: 'Novel deleted successfully. ID available for reuse.',
                        deletedId: novelId
                    });
                }
            );
        });
    });
});

// Review routes
app.post('/add-review', (req, res) => {
    if (!req.session.user) {
        return res.status(401).json({ error: 'Authentication required' });
    }
    
    const { novelID, rating, comment } = req.body;
    
    db.get('SELECT * FROM Reviews WHERE UserID = ? AND VisualNovelID = ?', 
        [req.session.user.id, novelID], (err, existingReview) => {
            if (err) {
                console.error('Error checking existing review:', err);
                return res.status(500).json({ error: 'Error submitting review' });
            }
            
            if (existingReview) {
                return res.status(400).json({ error: 'You have already reviewed this novel' });
            }
            
            db.run(
                `INSERT INTO Reviews (UserID, UserName, Rating, Comment, VisualNovelID) 
                 VALUES (?, ?, ?, ?, ?)`,
                [req.session.user.id, req.session.user.username, rating, comment, novelID],
                function(err) {
                    if (err) {
                        console.error('Error adding review:', err);
                        return res.status(500).json({ error: 'Error submitting review' });
                    }
                    res.json({ success: true, message: 'Review added successfully' });
                }
            );
        });
});

// Start the server
const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});