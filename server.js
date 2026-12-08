const express=require('express'),session=require('express-session'),helmet=require('helmet'),rl=require('express-rate-limit'),
bcrypt=require('bcryptjs'),Database=require('better-sqlite3'),crypto=require('crypto'),path=require('path');
const db=new Database('data.db'),app=express();
db.exec(`CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY,username TEXT UNIQUE,hash TEXT);
CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY,title TEXT,summary TEXT,details TEXT,image TEXT,visible INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS testimonials(id INTEGER PRIMARY KEY,name TEXT,text TEXT,visible INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS inquiries(id INTEGER PRIMARY KEY,name TEXT,phone TEXT,service TEXT,message TEXT,status TEXT DEFAULT 'new',created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT)`);
const KEYS=['company','about','phone','whatsapp','email','address','hours','facebook','instagram','disclaimer'];
if(!db.prepare('SELECT 1 FROM admins').get()){
  const pw=process.env.ADMIN_PASSWORD||crypto.randomBytes(9).toString('hex');
  if(pw.length<10)throw new Error('ADMIN_PASSWORD must be 10+ characters');
  const u=process.env.ADMIN_USER||'admin';
  db.prepare('INSERT INTO admins(username,hash) VALUES(?,?)').run(u,bcrypt.hashSync(pw,12));
  console.log(`Admin created. user: ${u}  password: ${process.env.ADMIN_PASSWORD?'(from env)':pw}`);
  const S=[['Cupping (Hijama)','Traditional cupping sessions in a clean, private setting.','A traditional practice performed by trained practitioners with hygiene as a priority. It is not a substitute for medical care; please consult a qualified health professional about any health concern.'],
  ['Islamic Ruqyah','Recitation of Quran and authentic supplications.','Ruqyah sessions follow Islamic tradition, with respectful guidance and spiritual support. We do not promise specific outcomes.'],
  ['Therapeutic Massage','Relaxing massage for comfort and well-being.','Massage aimed at relaxation and comfort. It is not a medical treatment.'],
  ['Herbal Remedies & Natural Products','Natural products and traditional herbal items.','Traditional natural products. They are not intended to diagnose, treat, cure or prevent any disease. Consult a health professional before use.'],
  ['Hajj & Umrah Services','Guidance and arrangements for your pilgrimage.','Help with planning, documents guidance, group arrangements and advice, so you can focus on worship.'],
  ['Marriage Services','Respectful introductions and guidance for marriage.','Confidential introductions and counselling-style guidance in line with Islamic values and good manners.']];
  S.forEach(s=>db.prepare('INSERT INTO services(title,summary,details,image) VALUES(?,?,?,?)').run(...s,''));
  Object.entries({company:'Sunbul Multi-Service',about:'Sunbul Multi-Service offers trusted, respectful services under one roof. Edit this text from the admin dashboard.',phone:'',whatsapp:'',email:'',address:'',facebook:'',instagram:'',disclaimer:'Our services are not a substitute for professional medical advice, diagnosis or treatment.'})
   .forEach(([k,v])=>db.prepare('INSERT INTO settings VALUES(?,?)').run(k,v));
}
['price','duration','hours','expect','notes'].forEach(c=>{try{db.exec('ALTER TABLE services ADD COLUMN '+c+' TEXT')}catch(e){}});
const DEF=[[/hijama|cupping/i,["A short chat about what you need and any health conditions", "Cups are applied by a trained practitioner", "Session length is confirmed when you book"],"Cupping is not a substitute for medical care. Tell the practitioner if you are pregnant, take blood thinners, or have a bleeding disorder, skin condition or any medical condition. If unsure, speak to your doctor first."],[/ruqyah/i,["A respectful, private session", "Recitation of Quran and authentic supplications", "Simple guidance you can continue at home"],"Ruqyah is spiritual support. It does not replace medical or mental-health care, and we cannot promise specific results."],[/massage/i,["A short talk about comfort areas and preferences", "Relaxing massage in a private setting", "You can ask to change the pressure at any time"],"For relaxation only, not a medical treatment. Tell us about injuries, pregnancy or medical conditions before the session."],[/herbal|natural/i,["Traditional natural products", "Ask about ingredients before you buy", "Clear information on how each product is normally used"],"These products are not intended to diagnose, treat, cure or prevent any disease. Check ingredients for allergies, and consult a health professional if you are pregnant or take medication."],[/hajj|umrah/i,["Guidance on the steps and requirements", "Help with planning and arrangements", "Answers to your questions while you prepare"],"Requirements, visas and dates are set by the authorities and can change. Always confirm the latest official information."],[/marriage/i,["A confidential first conversation", "Respectful introductions in line with Islamic values", "Guidance for the couple and their families"],"Everything you share with us is kept confidential. We encourage involving family (wali) as appropriate."]];
db.prepare("SELECT id,title FROM services WHERE expect IS NULL").all().forEach(r=>{const d=DEF.find(x=>x[0].test(r.title));if(d)db.prepare('UPDATE services SET expect=?,notes=? WHERE id=?').run(d[1].join('\n'),d[2],r.id)});
const settings=()=>Object.fromEntries(db.prepare('SELECT * FROM settings').all().map(r=>[r.key,r.value]));
const str=(v,n=2000)=>String(v??'').trim().slice(0,n);
app.set('trust proxy',1);
app.use(helmet({contentSecurityPolicy:{directives:{...helmet.contentSecurityPolicy.getDefaultDirectives(),'script-src':["'self'","'unsafe-inline'"],'img-src':["'self'",'data:','https:']}}}));app.use(express.json({limit:'50kb'}));
app.use(session({name:'sid',secret:process.env.SESSION_SECRET||crypto.randomBytes(32).toString('hex'),resave:false,saveUninitialized:false,
 cookie:{httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',maxAge:8*36e5}}));
// CSRF defence: state-changing requests must be JSON (cannot be sent cross-site by plain forms) + SameSite=strict cookie
app.use('/api',(q,s,n)=>q.method==='GET'||q.is('json')?n():s.status(415).json({error:'JSON only'}));
const auth=(q,s,n)=>q.session.admin?n():s.status(401).json({error:'Please log in'});

app.get('/api/site',(q,s)=>s.json({settings:settings(),
 services:db.prepare('SELECT id,title,summary,details,price,duration,hours,expect,notes,image,visible FROM services WHERE visible=1 ORDER BY id').all(),
 testimonials:db.prepare('SELECT name,text,visible FROM testimonials WHERE visible=1 ORDER BY id DESC').all()}));
app.post('/api/inquiries',rl({windowMs:6e5,max:5}),(q,s)=>{
 if(str(q.body.website))return s.json({ok:1}); // honeypot
 const b={name:str(q.body.name,100),phone:str(q.body.phone,30),service:str(q.body.service,100),message:str(q.body.message,2000)};
 if(!b.name||b.phone.length<6||!b.message)return s.status(400).json({error:'Please fill in name, phone and message.'});
 db.prepare('INSERT INTO inquiries(name,phone,service,message) VALUES(?,?,?,?)').run(b.name,b.phone,b.service,b.message);s.json({ok:1});});

app.post('/api/login',rl({windowMs:9e5,max:10}),(q,s)=>{
 const u=db.prepare('SELECT * FROM admins WHERE username=?').get(str(q.body.username,60));
 if(!u||!bcrypt.compareSync(str(q.body.password,200),u.hash))return s.status(401).json({error:'Invalid username or password'});
 q.session.regenerate(()=>{q.session.admin=u.id;s.json({ok:1});});});
app.post('/api/logout',(q,s)=>q.session.destroy(()=>{s.clearCookie('sid');s.json({ok:1});}));
app.get('/api/admin/me',auth,(q,s)=>s.json({ok:1}));
app.get('/api/admin/stats',auth,(q,s)=>{const c=t=>db.prepare(`SELECT COUNT(*) n FROM ${t}`).get().n;
 s.json({services:c('services'),testimonials:c('testimonials'),inquiries:c('inquiries'),newInquiries:db.prepare("SELECT COUNT(*) n FROM inquiries WHERE status='new'").get().n});});

function crud(name,cols){ // table/cols are hard-coded below, values always parameterised
 const vals=b=>cols.map(c=>c==='visible'?(b.visible?1:0):str(b[c],c==='image'?500:2000));
 app.get(`/api/admin/${name}`,auth,(q,s)=>s.json(db.prepare(`SELECT * FROM ${name} ORDER BY id`).all()));
 app.post(`/api/admin/${name}`,auth,(q,s)=>s.json({id:db.prepare(`INSERT INTO ${name}(${cols}) VALUES(${cols.map(()=>'?')})`).run(vals(q.body)).lastInsertRowid}));
 app.put(`/api/admin/${name}/:id`,auth,(q,s)=>{db.prepare(`UPDATE ${name} SET ${cols.map(c=>c+'=?')} WHERE id=?`).run(...vals(q.body),+q.params.id);s.json({ok:1});});
 app.delete(`/api/admin/${name}/:id`,auth,(q,s)=>{db.prepare(`DELETE FROM ${name} WHERE id=?`).run(+q.params.id);s.json({ok:1});});}
crud('services',['title','summary','details','price','duration','hours','expect','notes','image','visible']);
crud('testimonials',['name','text','visible']);
app.get('/api/admin/inquiries',auth,(q,s)=>s.json(db.prepare('SELECT * FROM inquiries ORDER BY id DESC').all()));
app.put('/api/admin/inquiries/:id',auth,(q,s)=>{const st=['new','contacted','closed'].includes(q.body.status)?q.body.status:'new';
 db.prepare('UPDATE inquiries SET status=? WHERE id=?').run(st,+q.params.id);s.json({ok:1});});
app.delete('/api/admin/inquiries/:id',auth,(q,s)=>{db.prepare('DELETE FROM inquiries WHERE id=?').run(+q.params.id);s.json({ok:1});});
app.get('/api/admin/settings',auth,(q,s)=>s.json(settings()));
app.put('/api/admin/settings',auth,(q,s)=>{KEYS.forEach(k=>db.prepare('INSERT OR REPLACE INTO settings VALUES(?,?)').run(k,str(q.body[k])));s.json({ok:1});});

// only these two pages are served (server.js and data.db are never exposed)
[['/','index.html'],['/admin','admin.html']]
 .forEach(([u,f])=>app.get(u,(q,s)=>s.sendFile(path.join(__dirname,f))));
app.listen(process.env.PORT||3000,()=>console.log('Running on http://localhost:'+(process.env.PORT||3000)));
