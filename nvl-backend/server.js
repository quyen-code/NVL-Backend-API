import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import bcrypt from 'bcryptjs';
import rateLimit from 'express-rate-limit';
import pg from 'pg';
import crypto from 'node:crypto';

const { Pool } = pg;
const app = express();
const PORT = Number(process.env.PORT || 10000);
const isProd = process.env.NODE_ENV === 'production';
if (!process.env.DATABASE_URL) throw new Error('Missing DATABASE_URL');
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) throw new Error('SESSION_SECRET must be at least 32 characters');
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false }, max: 10 });
const origins = (process.env.ALLOWED_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean);
const PgStore = connectPgSimple(session);

app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' }, contentSecurityPolicy: false }));
app.use(cors({ origin(origin, cb) { if (!origin || origins.includes(origin) || (!isProd && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin))) return cb(null, true); return cb(new Error('Origin không được phép truy cập API.')); }, credentials: true, methods: ['GET','POST','PUT','PATCH','DELETE','OPTIONS'], allowedHeaders: ['Content-Type'] }));
app.use(express.json({ limit: '1mb' }));
app.use(session({ name: 'nvl.sid', store: new PgStore({ pool, createTableIfMissing: true }), secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, rolling: true, cookie: { httpOnly: true, secure: isProd, sameSite: 'none', maxAge: 8 * 60 * 60 * 1000 } }));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false, message: { error: 'Bạn thao tác quá nhiều lần. Vui lòng thử lại sau 15 phút.' } });
const comboNames = ['Toán, Lý, Hóa','Toán, Lý, Địa','Toán, Văn, Lý','Văn, Địa, Hóa'];
const classCounts = [3,3,3,4];
const subjects = ['Ngữ văn','Toán','Tiếng Anh','KHTN','Lịch sử - Địa lý','Tin học','GDCD','Công nghệ'];
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const event = (username,eventType) => pool.query('INSERT INTO security_events(username,event_type) VALUES($1,$2)',[username,eventType]).catch(()=>{});
const studentOnly = (req,res,next) => req.session.studentId ? next() : res.status(401).json({error:'Vui lòng đăng nhập tài khoản học sinh.'});
const adminOnly = (req,res,next) => req.session.adminId ? next() : res.status(401).json({error:'Bạn chưa đăng nhập quản trị.'});
const usernameClean = v => String(v ?? '').trim();
const validUsername = v => /^[\p{L}\p{N}_.@-]{3,40}$/u.test(v);
const validPassword = v => { if (typeof v !== 'string') return false; const chars = Array.from(v.normalize('NFC')); return chars.length >= 8 && chars.length <= 128 && /^\p{Lu}/u.test(v.normalize('NFC')) && chars.filter(c => /\p{L}/u.test(c)).length >= 5 && /\p{N}/u.test(v) && /[^\p{L}\p{N}\s]/u.test(v); };

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS students (
      id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
      failed_attempts INT NOT NULL DEFAULT 0, locked_until TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS admins (
      id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
      failed_attempts INT NOT NULL DEFAULT 0, locked_until TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS registrations (
      id TEXT PRIMARY KEY, student_id BIGINT NOT NULL REFERENCES students(id), data JSONB NOT NULL,
      assigned JSONB, sequence BIGSERIAL, registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS class_capacities (
      combo_index INT NOT NULL, class_number INT NOT NULL, capacity INT,
      PRIMARY KEY(combo_index,class_number)
    );
    CREATE TABLE IF NOT EXISTS security_events (
      id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL, event_type TEXT NOT NULL, occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS registrations_student_idx ON registrations(student_id);
    CREATE INDEX IF NOT EXISTS registrations_time_idx ON registrations(registered_at DESC);
  `);
  for (let c=0;c<comboNames.length;c++) for(let n=1;n<=classCounts[c];n++) await pool.query('INSERT INTO class_capacities(combo_index,class_number,capacity) VALUES($1,$2,NULL) ON CONFLICT DO NOTHING',[c,n]);
  if (process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD && !process.env.ADMIN_PASSWORD.startsWith('REPLACE_')) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
    await pool.query('INSERT INTO admins(username,password_hash) VALUES($1,$2) ON CONFLICT(username) DO NOTHING',[process.env.ADMIN_USERNAME,hash]);
  }
}

app.get('/health', (req,res) => res.json({ok:true,service:'NVL Registration API',time:new Date().toISOString()}));
app.post('/api/student/register', authLimiter, asyncRoute(async(req,res)=>{
  const username=usernameClean(req.body.username), password=req.body.password;
  if(!validUsername(username)) return res.status(400).json({error:'Tên đăng nhập phải dài 3–40 ký tự; chỉ dùng chữ, số, dấu chấm, gạch dưới, @ hoặc -.'});
  if(!validPassword(password)) return res.status(400).json({error:'Mật khẩu phải có từ 8 đến 128 ký tự.'});
  const hash=await bcrypt.hash(password,12);
  try { await pool.query('INSERT INTO students(username,password_hash) VALUES($1,$2)',[username,hash]); }
  catch(e){ if(e.code==='23505') return res.status(409).json({error:'Tên đăng nhập đã tồn tại.'}); throw e; }
  await event(`student:${username}`,'student_registered'); res.status(201).json({username});
}));
app.post('/api/student/login', authLimiter, asyncRoute(async(req,res)=>{
  const username=usernameClean(req.body.username), row=(await pool.query('SELECT * FROM students WHERE username=$1',[username])).rows[0];
  if(!row){await event(`student:${username}`,'student_login_failed');return res.status(401).json({error:'Tên đăng nhập hoặc mật khẩu không đúng.'});}
  if(row.locked_until && new Date(row.locked_until)>new Date()){await event(`student:${username}`,'student_login_blocked');return res.status(423).json({error:'Tài khoản đang tạm khóa. Vui lòng liên hệ nhà trường.'});}
  if(!await bcrypt.compare(String(req.body.password||''),row.password_hash)){
    const attempts=row.failed_attempts+1, locked=attempts>=5;
    await pool.query('UPDATE students SET failed_attempts=$1,locked_until=$2 WHERE id=$3',[locked?0:attempts,locked?new Date(Date.now()+15*60*1000):null,row.id]);
    await event(`student:${username}`,locked?'student_account_locked':attempts>=3?'student_login_suspicious':'student_login_failed');
    return res.status(401).json({error:locked?'Bạn đã nhập sai quá nhiều lần. Tài khoản tạm khóa 15 phút.':'Tên đăng nhập hoặc mật khẩu không đúng.'});
  }
  await pool.query('UPDATE students SET failed_attempts=0,locked_until=NULL WHERE id=$1',[row.id]);
  req.session.studentId=row.id; req.session.studentUsername=row.username; await event(`student:${username}`,'student_login_success'); res.json({username:row.username});
}));
app.get('/api/student/me', studentOnly,(req,res)=>res.json({username:req.session.studentUsername}));
app.post('/api/student/logout',(req,res)=>{if(req.session.studentUsername)event(`student:${req.session.studentUsername}`,'student_logout');req.session.destroy(()=>res.json({ok:true}));});
app.post('/api/registrations',studentOnly,asyncRoute(async(req,res)=>{
  const d=req.body||{}; if(!String(d.hoten||'').trim() || !d.scores || !Array.isArray(d.combinations)) return res.status(400).json({error:'Dữ liệu phiếu đăng ký chưa đầy đủ.'});
  for(const s of subjects){const n=Number(d.scores[s]);if(!Number.isFinite(n)||n<0||n>10)return res.status(400).json({error:`Điểm môn ${s} phải từ 0 đến 10.`});}
  const id=String(d.id||crypto.randomUUID());
  const data={...d,id,registeredAt:new Date().toISOString()};
  await pool.query('INSERT INTO registrations(id,student_id,data) VALUES($1,$2,$3)',[id,req.session.studentId,data]); res.status(201).json({id,ok:true});
}));

app.post('/api/admin/login',authLimiter,asyncRoute(async(req,res)=>{
  const username=usernameClean(req.body.username), row=(await pool.query('SELECT * FROM admins WHERE username=$1',[username])).rows[0];
  if(!row){await event(username,'login_failed');return res.status(401).json({error:'Tên đăng nhập hoặc mật khẩu quản trị không đúng.'});}
  if(row.locked_until && new Date(row.locked_until)>new Date()){await event(username,'login_blocked');return res.status(423).json({error:'Tài khoản quản trị tạm khóa 15 phút.'});}
  if(!await bcrypt.compare(String(req.body.password||''),row.password_hash)){
    const n=row.failed_attempts+1,locked=n>=5; await pool.query('UPDATE admins SET failed_attempts=$1,locked_until=$2 WHERE id=$3',[locked?0:n,locked?new Date(Date.now()+15*60*1000):null,row.id]);
    await event(username,n>=3?'admin_login_suspicious':'login_failed');return res.status(401).json({error:locked?'Tài khoản quản trị tạm khóa 15 phút.':'Tên đăng nhập hoặc mật khẩu quản trị không đúng.'});
  }
  await pool.query('UPDATE admins SET failed_attempts=0,locked_until=NULL WHERE id=$1',[row.id]);req.session.adminId=row.id;req.session.adminUsername=row.username;await event(username,'login_success');res.json({username});
}));
app.get('/api/admin/me',adminOnly,(req,res)=>res.json({username:req.session.adminUsername}));
app.post('/api/admin/logout',(req,res)=>{req.session.destroy(()=>res.json({ok:true}));});
app.get('/api/admin/classes',adminOnly,asyncRoute(async(req,res)=>{const rows=(await pool.query('SELECT * FROM class_capacities ORDER BY combo_index,class_number')).rows;res.json(rows.map(r=>({comboIndex:r.combo_index,classNumber:r.class_number,capacity:r.capacity,comboName:comboNames[r.combo_index]})));}));
app.put('/api/admin/classes',adminOnly,asyncRoute(async(req,res)=>{
  const rows=req.body.classes;if(!Array.isArray(rows))return res.status(400).json({error:'Danh sách sức chứa không hợp lệ.'});
  const client=await pool.connect();try{await client.query('BEGIN');for(const r of rows){if(!Number.isInteger(r.comboIndex)||!Number.isInteger(r.classNumber)||r.comboIndex<0||r.comboIndex>=comboNames.length||r.classNumber<1||r.classNumber>classCounts[r.comboIndex]||(r.capacity!==null&&(!Number.isInteger(r.capacity)||r.capacity<1||r.capacity>80)))throw new Error('Sức chứa phải từ 1 đến 80 hoặc để trống.');await client.query('UPDATE class_capacities SET capacity=$1 WHERE combo_index=$2 AND class_number=$3',[r.capacity,r.comboIndex,r.classNumber]);}await client.query('UPDATE registrations SET assigned=NULL');await client.query('COMMIT');}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}await event(req.session.adminUsername,'class_capacities_updated');res.json({ok:true});
}));
app.get('/api/admin/registrations',adminOnly,asyncRoute(async(req,res)=>{const rows=(await pool.query('SELECT id,data,assigned,sequence,registered_at FROM registrations ORDER BY sequence')).rows;const filter=req.query.combo;res.json(rows.map(r=>({...r.data,id:r.id,assigned:r.assigned,sequence:Number(r.sequence),registeredAt:r.registered_at})).filter(r=>filter==='all'||filter===undefined||r.combinations?.some(c=>c.priority==='ƯT1'&&String(comboNames.indexOf(c.name))===String(filter))||r.combinations?.some(c=>c.priority==='ƯT2'&&String(comboNames.indexOf(c.name))===String(filter))));}));
app.get('/api/admin/summary',adminOnly,asyncRoute(async(req,res)=>{const rows=(await pool.query('SELECT data FROM registrations')).rows;const total=rows.length,assigned=(await pool.query('SELECT COUNT(*)::int n FROM registrations WHERE assigned IS NOT NULL')).rows[0].n;res.json({total,assigned,unassigned:total-assigned,byCombination:comboNames.map(name=>({name,count:rows.filter(r=>r.data.combinations?.some(c=>c.name===name)).length}))});}));
app.get('/api/admin/student-accounts',adminOnly,asyncRoute(async(req,res)=>{const rows=(await pool.query('SELECT id,username,failed_attempts,locked_until,created_at FROM students ORDER BY created_at DESC')).rows;res.json(rows.map(r=>({id:String(r.id),username:r.username,failedAttempts:r.failed_attempts,locked:Boolean(r.locked_until&&new Date(r.locked_until)>new Date()),createdAt:r.created_at})));}));
app.post('/api/admin/student-accounts/:id/:action',adminOnly,asyncRoute(async(req,res)=>{if(!['lock','unlock'].includes(req.params.action))return res.status(400).json({error:'Thao tác không hợp lệ.'});const id=Number(req.params.id);const result=req.params.action==='lock'?await pool.query("UPDATE students SET locked_until=NOW()+INTERVAL '100 years' WHERE id=$1",[id]):await pool.query('UPDATE students SET locked_until=NULL,failed_attempts=0 WHERE id=$1',[id]);if(!result.rowCount)return res.status(404).json({error:'Không tìm thấy tài khoản.'});await event(req.session.adminUsername,req.params.action==='lock'?'student_account_admin_locked':'student_account_admin_unlocked');res.json({ok:true});}));
app.patch('/api/admin/registrations/:id',adminOnly,asyncRoute(async(req,res)=>{const old=(await pool.query('SELECT data FROM registrations WHERE id=$1',[req.params.id])).rows[0];if(!old)return res.status(404).json({error:'Không tìm thấy hồ sơ.'});const d={...old.data};if(req.body.hoten!==undefined)d.hoten=String(req.body.hoten).trim();if(req.body.sdt!==undefined)d.sdt=String(req.body.sdt).trim();if(req.body.scores){for(const s of subjects){const n=Number(req.body.scores[s]);if(!Number.isFinite(n)||n<0||n>10)return res.status(400).json({error:`Điểm ${s} không hợp lệ.`});}d.scores=req.body.scores;d.average=(subjects.reduce((a,s)=>a+Number(d.scores[s]),0)/subjects.length).toFixed(2);}await pool.query('UPDATE registrations SET data=$1,assigned=NULL WHERE id=$2',[d,req.params.id]);await event(req.session.adminUsername,'application_updated');res.json({ok:true});}));
app.delete('/api/admin/registrations/:id',adminOnly,asyncRoute(async(req,res)=>{const r=await pool.query('DELETE FROM registrations WHERE id=$1',[req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Không tìm thấy hồ sơ.'});await event(req.session.adminUsername,'application_deleted');res.status(204).end();}));
app.post('/api/admin/allocate',adminOnly,asyncRoute(async(req,res)=>{
  const client=await pool.connect();let assigned=0,unassigned=0;try{await client.query('BEGIN');await client.query('UPDATE registrations SET assigned=NULL');const regs=(await client.query('SELECT id,data FROM registrations ORDER BY sequence')).rows;const caps=(await client.query('SELECT * FROM class_capacities ORDER BY combo_index,class_number')).rows;const used=new Map();for(const c of caps)used.set(`${c.combo_index}:${c.class_number}`,0);
    for(const r of regs){const choices=[...(r.data.combinations||[])].sort((a,b)=>(a.priority==='ƯT1'?-1:1)-(b.priority==='ƯT1'?-1:1));let placement=null;for(const choice of choices){const ci=comboNames.indexOf(choice.name);if(ci<0)continue;for(const c of caps.filter(x=>x.combo_index===ci)){const key=`${ci}:${c.class_number}`,count=used.get(key)||0;if(c.capacity!==null&&count<c.capacity){placement={comboIndex:ci,classNumber:c.class_number};used.set(key,count+1);break;}}if(placement)break;}if(placement){await client.query('UPDATE registrations SET assigned=$1 WHERE id=$2',[placement,r.id]);assigned++;}else unassigned++;}
    await client.query('COMMIT');}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}await event(req.session.adminUsername,'automatic_allocation');res.json({assigned,unassigned});
}));
app.get('/api/admin/security-events',adminOnly,asyncRoute(async(req,res)=>{const after=Number(req.query.afterId||0);const rows=(await pool.query('SELECT id,username,event_type,occurred_at FROM security_events WHERE id>$1 ORDER BY id DESC LIMIT 200',[after])).rows;res.json(rows.reverse().map(r=>({id:Number(r.id),username:r.username,eventType:r.event_type,occurredAt:r.occurred_at})));}));
// Push is optional in the current UI; return an explicit unsupported status rather than breaking dashboard loading.
app.get('/api/admin/push/public-key',adminOnly,(req,res)=>res.status(503).json({error:'Thông báo đẩy chưa được cấu hình trên máy chủ.'}));
app.post('/api/admin/push/subscription',adminOnly,(req,res)=>res.status(503).json({error:'Thông báo đẩy chưa được cấu hình trên máy chủ.'}));
app.use((err,req,res,next)=>{console.error(err);if(err.message?.includes('Origin'))return res.status(403).json({error:err.message});res.status(500).json({error:'Lỗi máy chủ. Vui lòng thử lại hoặc liên hệ quản trị hệ thống.'});});
await initDb();
app.listen(PORT,()=>console.log(`NVL API listening on ${PORT}`));
