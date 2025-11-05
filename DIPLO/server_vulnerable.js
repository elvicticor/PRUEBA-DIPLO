// server_vulnerable.js
const express = require('express');
const mysql = require('mysql2');
const bodyParser = require('body-parser');
const path = require('path');

const app = express();
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname,'public')));

const db = mysql.createConnection({
  host:'localhost', user:'root', password:'123456789', database:'pentest_app'
});
db.connect(err => { if(err) console.error('DB err', err); else console.log('DB connected'); });

// API: devolver cursos
app.get('/api/courses', (req,res)=>{
  db.query('SELECT id, title, description, youtube_link FROM courses', (err,rows)=> {
    if(err) return res.status(500).json({error: 'db error'});
    res.json(rows);
  });
});

// Vulnerable search (REFLECTED XSS possible)
app.get('/search', (req,res)=>{
  const q = req.query.q || '';
  // NOTA: aquí devolvemos texto sin escape
  const sql = "SELECT id, title, description, youtube_link FROM courses WHERE title LIKE '%" + q + "%'";
  db.query(sql, (err,rows)=>{
    if(err) return res.status(500).send('DB error');
    let html = '<h2>Resultados</h2>';
    html += '<div>Buscaste: ' + q + '</div>'; // reflected without escaping -> XSS
    rows.forEach(r=>{
      html += `<div><h3>${r.title}</h3><p>${r.description}</p><a href="${r.youtube_link}" target="_blank">YouTube</a></div>`;
    });
    res.send(html);
  });
});

// Vulnerable register (SQLi possible + password stored plaintext)
app.post('/register', (req,res)=>{
  const {username, password, email} = req.body;
  const sql = `INSERT INTO users (username,password,email) VALUES ('${username}','${password}','${email}')`;
  db.query(sql, (err,result)=>{
    if(err) return res.status(500).send('Error creando usuario: ' + err.message);
    res.send('Usuario creado');
  });
});

// Vulnerable login (SQLi possible)
app.post('/login', (req,res)=>{
  const {username, password} = req.body;
  // concatenated query -> SQLi
  const sql = `SELECT id, username FROM users WHERE username='${username}' AND password='${password}' LIMIT 1`;
  db.query(sql, (err,rows)=>{
    if(err) return res.status(500).send('DB err');
    if(rows && rows.length) return res.send('Login OK. Bienvenido ' + rows[0].username);
    res.status(401).send('Credenciales invalidas');
  });
});

app.listen(3000, ()=> console.log('Vulnerable app en :3000'));
