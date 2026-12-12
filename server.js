
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.SESSION_SECRET;

if (!SECRET) {
  console.error("SESSION_SECRET is required");
  process.exit(1);
}

const db = new Database(process.env.DB_PATH || "./skybet.sqlite");
db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 points INTEGER DEFAULT 0,
 best_score INTEGER DEFAULT 0,
 trips INTEGER DEFAULT 0,
 last_daily TEXT
);
CREATE TABLE IF NOT EXISTS rounds (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 score INTEGER NOT NULL,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const q = {
 user: db.prepare("SELECT * FROM users WHERE id=?"),
 byName: db.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE"),
 create: db.prepare("INSERT INTO users(username,password_hash) VALUES(?,?)"),
 daily: db.prepare("UPDATE users SET points=points+10,last_daily=? WHERE id=?"),
 finish: db.prepare("UPDATE users SET points=points+?,best_score=MAX(best_score,?),trips=trips+1 WHERE id=?"),
 round: db.prepare("INSERT INTO rounds(user_id,score) VALUES(?,?)"),
 history: db.prepare("SELECT score,created_at FROM rounds WHERE user_id=? ORDER BY id DESC LIMIT 10"),
 leaders: db.prepare("SELECT username,best_score FROM users ORDER BY best_score DESC LIMIT 10")
};

app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"10kb"}));

app.use(session({
 store: new SQLiteStore({db:"sessions.sqlite"}),
 secret: SECRET,
 resave:false,
 saveUninitialized:false,
 cookie:{
  httpOnly:true,
  sameSite:"lax",
  secure:process.env.NODE_ENV==="production",
  maxAge:7*24*60*60*1000
 }
}));

const authLimit = rateLimit({windowMs:900000,limit:20});
const gameLimit = rateLimit({windowMs:60000,limit:40});

app.use(express.static(path.join(__dirname,"public")));

function loginRequired(req,res,next){
 if(!req.session.userId)
  return res.status(401).json({error:"سجل الدخول أولاً"});
 next();
}

function safeUser(u){
 return {
  username:u.username,
  points:u.points,
  best:u.best_score,
  trips:u.trips,
  lastDaily:u.last_daily
 };
}

app.post("/api/register",authLimit,async(req,res)=>{
 const username=String(req.body.username||"").trim();
 const password=String(req.body.password||"");

 if(!/^[\p{L}\p{N}_]{3,18}$/u.test(username))
  return res.status(400).json({error:"اسم اللاعب من 3 إلى 18 حرفاً"});

 if(password.length<8||password.length>72)
  return res.status(400).json({error:"كلمة المرور 8 أحرف على الأقل"});

 try{
  const hash=await bcrypt.hash(password,12);
  const result=q.create.run(username,hash);
  req.session.userId=Number(result.lastInsertRowid);
  res.json({ok:true});
 }catch(e){
  res.status(409).json({error:"اسم اللاعب مستخدم"});
 }
});

app.post("/api/login",authLimit,async(req,res)=>{
 const username=String(req.body.username||"").trim();
 const password=String(req.body.password||"");
 const user=q.byName.get(username);

 if(!user||!(await bcrypt.compare(password,user.password_hash)))
  return res.status(401).json({error:"بيانات الدخول غير صحيحة"});

 req.session.regenerate(err=>{
  if(err)return res.status(500).json({error:"خطأ في الدخول"});
  req.session.userId=user.id;
  res.json({ok:true});
 });
});

app.post("/api/logout",(req,res)=>{
 req.session.destroy(()=>res.json({ok:true}));
});

app.get("/api/me",loginRequired,(req,res)=>{
 const user=q.user.get(req.session.userId);
 if(!user)return res.status(401).json({error:"الحساب غير موجود"});
 res.json(safeUser(user));
});

app.post("/api/daily",loginRequired,gameLimit,(req,res)=>{
 const user=q.user.get(req.session.userId);
 const day=new Date().toISOString().slice(0,10);

 if(user.last_daily===day)
  return res.status(409).json({error:"استلمت مكافأة اليوم"});

 q.daily.run(day,req.session.userId);
 res.json(safeUser(q.user.get(req.session.userId)));
});

app.post("/api/round",loginRequired,gameLimit,(req,res)=>{
 const score=Number(req.body.score);

 if(!Number.isInteger(score)||score<0||score>25)
  return res.status(400).json({error:"النتيجة غير صالحة"});

 const transaction=db.transaction(()=>{
  q.finish.run(score,score,req.session.userId);
  q.round.run(req.session.userId,score);
 });

 transaction();
 res.json(safeUser(q.user.get(req.session.userId)));
});

app.get("/api/history",loginRequired,(req,res)=>{
 res.json(q.history.all(req.session.userId));
});

app.get("/api/leaders",(req,res)=>{
 res.json(q.leaders.all());
});

app.get("/api/health",(req,res)=>{
 res.json({ok:true,app:"SKYBET"});
});

app.listen(PORT,()=>{
 console.log("SKYBET running on port "+PORT);
});
