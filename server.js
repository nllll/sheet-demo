const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const fs = require('fs');

const SECRET = process.env.JWT_SECRET || 'change-me-in-prod';
const PORT = process.env.PORT || 8080;
const DB = path.join(__dirname, 'data.db');

const db = new Database(DB);
db.pragma('journal_mode = WAL');
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
CREATE TABLE IF NOT EXISTS sheets(id INTEGER PRIMARY KEY, name TEXT, data TEXT, owner INTEGER, updated INTEGER);`);

// seed admin
const cnt = db.prepare('SELECT COUNT(*) c FROM users').get().c;
if (!cnt) {
  const h = bcrypt.hashSync('admin123', 10);
  db.prepare('INSERT INTO users(username,password) VALUES(?,?)').run('admin', h);
  console.log('seeded admin / admin123');
}

const app = express();
app.use(express.json({limit:'50mb'}));
app.use(express.static(path.join(__dirname,'public')));

app.post('/api/login', (req,res)=>{
  const {username,password}=req.body||{};
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if(!u || !bcrypt.compareSync(password,u.password)) return res.status(401).json({error:'bad creds'});
  const token = jwt.sign({id:u.id,username:u.username}, SECRET, {expiresIn:'7d'});
  res.json({token,username:u.username});
});

function auth(req,res,next){
  const h = req.headers.authorization||'';
  const t = h.startsWith('Bearer ')?h.slice(7):null;
  try{ req.user = jwt.verify(t,SECRET); next(); }catch(e){ res.status(401).json({error:'unauth'}); }
}

app.get('/api/sheets', auth, (req,res)=>{
  const rows = db.prepare('SELECT id,name,updated FROM sheets ORDER BY updated DESC').all();
  res.json(rows);
});
app.post('/api/sheets', auth, (req,res)=>{
  const {name,data}=req.body;
  const info = db.prepare('INSERT INTO sheets(name,data,owner,updated) VALUES(?,?,?,?)').run(name||'未命名', JSON.stringify(data||null), req.user.id, Date.now());
  res.json({id:info.lastInsertRowid});
});
app.get('/api/sheets/:id', auth, (req,res)=>{
  const r = db.prepare('SELECT * FROM sheets WHERE id=?').get(req.params.id);
  if(!r) return res.status(404).json({error:'not found'});
  res.json({id:r.id,name:r.name,data:JSON.parse(r.data),updated:r.updated});
});
app.put('/api/sheets/:id', auth, (req,res)=>{
  const {name,data}=req.body;
  db.prepare('UPDATE sheets SET name=?,data=?,updated=? WHERE id=?').run(name, JSON.stringify(data), Date.now(), req.params.id);
  res.json({ok:true});
});
app.post('/api/users', auth, (req,res)=>{
  const {username,password}=req.body||{};
  if(!username||!password) return res.status(400).json({error:'missing'});
  try{ db.prepare('INSERT INTO users(username,password) VALUES(?,?)').run(username, bcrypt.hashSync(password,10)); res.json({ok:true}); }
  catch(e){ res.status(409).json({error:'exists'}); }
});

app.listen(PORT, ()=>console.log('listening on',PORT));
