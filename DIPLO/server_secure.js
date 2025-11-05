// server_secure.js
const express = require('express');
const mysql = require('mysql2/promise');
const bodyParser = require('body-parser');
const path = require('path');
const bcrypt = require('bcrypt');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const xss = require('xss'); // para sanitizar text nodes (opcional)

const app = express();
app.use(helmet());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname,'public')));

const limiter = rateLimit({ windowMs: 60*1000, max: 30 });
app.use(limiter);

async function main(){
  const db = await mysql.createPool({host:'localhost', user:'root', password:'tu_password', database:'pentest_app', waitForConnections:true, connectionLimit:10});

  app.get('/api/courses', async (req,res)=>{
    const [rows] = await db.query('SELECT id, title, description, youtube_link FROM courses');
    res.json(rows);
  });

  // Secure search: prepared stmt + escape output
  app.get('/search', async (req,res)=>{
    const q = req.query.q || '';
    const like = '%' + q + '%';
    const [rows] = await db.execute('SELECT id,title,description,youtube_link FROM courses WHERE title LIKE ?', [like]);
    let html = '<h2>Resultados</h2>';
    html += '<div>Buscaste: ' + escapeHtml(q) + '</div>';
    rows.forEach(r=>{
      html += `<div><h3>${escapeHtml(r.title)}</h3><p>${escapeHtml(r.description)}</p><a rel="noopener" target="_blank" href="${escapeAttr(r.youtube_link)}">YouTube</a></div>`;
    });
    res.set('Content-Security-Policy', "default-src 'self' https://www.youtube.com");
    res.send(html);
  });

  // Secure register: hash password
  app.post('/register', async (req,res)=>{
    const {username, password, email} = req.body;
    const hashed = await bcrypt.hash(password, 12);
    await db.execute('INSERT INTO users (username,password,email) VALUES (?, ?, ?)', [username, hashed, email]);
    res.send('Usuario creado (seguro)');
  });

  // Secure login: compare hashed password
  app.post('/login', async (req,res)=>{
    const {username, password} = req.body;
    const [rows] = await db.execute('SELECT id, password FROM users WHERE username=? LIMIT 1', [username]);
    if(rows.length === 0) return res.status(401).send('Usuario no existe');
    const match = await bcrypt.compare(password, rows[0].password);
    if(!match) return res.status(401).send('Credenciales invalidas');
    res.send('Login OK (seguro)');
  });

  app.listen(3001, ()=> console.log('App segura en :3001'));
}
main().catch(e=>console.error(e));

// Helpers:
function escapeHtml(str=''){ return String(str).replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[s]); }
function escapeAttr(s=''){ return escapeHtml(s); }
