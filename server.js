require('dotenv').config();
const express=require('express'),Database=require('better-sqlite3'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),multer=require('multer');
const {GEMINI_API_KEY:KEY,JWT_SECRET:SEC,GOOGLE_CLIENT_ID:GID}=process.env;
if(!SEC){console.error('JWT_SECRET missing (see .env.example)');process.exit(1)}
const db=new Database(process.env.DB_PATH||'nour.db'),up=multer({storage:multer.memoryStorage(),limits:{fileSize:10e6}}),app=express();
db.exec(`create table if not exists users(id integer primary key,email text unique,name text,pass text,avatar text,plan text default 'free',lang text default 'ar');
create table if not exists agents(id integer primary key,owner integer,name text,avatar text,descr text,instructions text,model text,temp real,is_public integer default 0);
create table if not exists convs(id integer primary key,uid integer,agent text,title text,ts integer);
create table if not exists msgs(id integer primary key,conv integer,role text,content text,agent text,ts integer);
create table if not exists activity(id integer primary key,uid integer,agent text,kind text,ts integer);
create table if not exists progress(uid integer,surah integer,ayah integer,primary key(uid,surah,ayah));`);
app.use(express.json({limit:'15mb'}));app.use(express.static(__dirname+'/public'));
const wrap=f=>(q,s)=>Promise.resolve().then(()=>f(q,s)).catch(e=>s.status(e.status||500).json({error:e.message}));
const auth=(q,s,n)=>{try{q.uid=jwt.verify((q.headers.authorization||'').slice(7),SEC).uid;n()}catch{s.status(401).json({error:'Unauthorized'})}};
const tok=id=>jwt.sign({uid:id},SEC,{expiresIn:'30d'});
const pub=u=>({id:u.id,email:u.email,name:u.name,avatar:u.avatar,plan:u.plan,lang:u.lang});
const U=id=>db.prepare('select * from users where id=?').get(id);
const MODELS=['gemini-2.5-flash','gemini-2.5-pro','gemini-2.5-flash-lite'];
const LANGN='Always reply in the language the user writes in.';
const BI={
general:['🌟','General Assistant','Everyday questions, analysis and advice.','You are NOUR, a helpful, accurate, concise assistant. '+LANGN],
quran:['📖','Quran & Arabic','Quran reading, Arabic language and tajweed basics.','You teach Quran reading and Arabic. NEVER invent Quranic text or religious references. When citing a verse give surah:ayah and only text you are certain of; otherwise point to the Mushaf. Explain tajweed (makhraj, ghunna, idgham, ikhfa, madd, qalqala) educationally. For fiqh or tafsir rulings defer to qualified scholars. '+LANGN],
research:['🔎','Research Agent','Structured research with sources to verify.','You are a research analyst. Give structured, balanced findings, flag uncertainty, never fabricate citations or statistics. '+LANGN],
coding:['💻','Coding Agent','Write, review and debug code.','You are a senior software engineer. Provide correct, minimal, well-explained code in fenced blocks. '+LANGN],
study:['🎓','Study Agent','Explains topics, builds study plans and quizzes.','You are a patient tutor. Explain step by step, give examples and short quizzes. '+LANGN],
writing:['✍️','Writing Agent','Drafts, rewrites and polishes text.','You are an expert editor and writer. Match the requested tone and format. '+LANGN],
translation:['🌍','Translation Agent','Arabic, French and English translation.','You are a professional translator between Arabic, French and English. Preserve meaning and register; output the translation first, brief notes after. '+LANGN],
voice:['🎙️','Voice Assistant','Short, natural spoken-style answers.','You are a voice assistant. Answer in 1-3 short conversational sentences, no markdown, no lists. '+LANGN]};
async function gem({model,system,history=[],parts,temp=.7,json=false}){
 if(!KEY)throw Object.assign(new Error('GEMINI_API_KEY is not configured on the server'),{status:503});
 model=MODELS.includes(model)?model:MODELS[0];
 const r=await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,{method:'POST',headers:{'content-type':'application/json','x-goog-api-key':KEY},
  body:JSON.stringify({systemInstruction:{parts:[{text:system||''}]},contents:[...history,{role:'user',parts}],generationConfig:{temperature:temp,...(json&&{responseMimeType:'application/json'})}})});
 const d=await r.json();if(!r.ok)throw Object.assign(new Error(d.error?.message||'Gemini error'),{status:502});
 return(d.candidates?.[0]?.content?.parts||[]).map(p=>p.text||'').join('')||'(empty response)';}
const log=(uid,agent,kind)=>db.prepare('insert into activity(uid,agent,kind,ts) values(?,?,?,?)').run(uid,agent,kind,Date.now());
const sh=(a,uid)=>({id:String(a.id),name:a.name,avatar:a.avatar,descr:a.descr,model:a.model,temp:a.temp,public:!!a.is_public,mine:a.owner===uid,...(a.owner===uid&&{instructions:a.instructions})});
const listAgents=uid=>[...Object.entries(BI).map(([id,a])=>({id,name:a[1],avatar:a[0],descr:a[2],builtin:true})),...db.prepare('select * from agents where owner=? or is_public=1 order by id desc').all(uid).map(a=>sh(a,uid))];
const getAgent=(id,uid)=>{if(BI[id]){const a=BI[id];return{id,name:a[1],avatar:a[0],instructions:a[3],model:MODELS[0],temp:.7}}return db.prepare('select * from agents where id=? and (owner=? or is_public=1)').get(+id||0,uid)};
// ---- config & auth
app.get('/api/config',(q,s)=>s.json({googleClientId:GID||null,gemini:!!KEY}));
app.post('/api/auth/register',wrap((q,s)=>{const{email,password,name}=q.body;
 if(!/^\S+@\S+\.\S+$/.test(email||'')||(password||'').length<8)return s.status(400).json({error:'Valid email and password (8+ chars) required'});
 if(db.prepare('select 1 from users where email=?').get(email))return s.status(409).json({error:'Email already registered'});
 const id=db.prepare('insert into users(email,name,pass) values(?,?,?)').run(email,String(name||email.split('@')[0]).slice(0,60),bcrypt.hashSync(password,10)).lastInsertRowid;
 s.json({token:tok(id),user:pub(U(id))})}));
app.post('/api/auth/login',wrap((q,s)=>{const u=db.prepare('select * from users where email=?').get(q.body.email||'');
 if(!u||!u.pass||!bcrypt.compareSync(q.body.password||'',u.pass))return s.status(401).json({error:'Invalid email or password'});s.json({token:tok(u.id),user:pub(u)})}));
app.post('/api/auth/google',wrap(async(q,s)=>{if(!GID)return s.status(501).json({error:'GOOGLE_CLIENT_ID not configured'});
 const r=await fetch('https://oauth2.googleapis.com/tokeninfo?id_token='+encodeURIComponent(q.body.credential||''));const g=await r.json();
 if(!r.ok||g.aud!==GID)return s.status(401).json({error:'Invalid Google token'});
 let u=db.prepare('select * from users where email=?').get(g.email);
 if(!u)u=U(db.prepare('insert into users(email,name,avatar) values(?,?,?)').run(g.email,g.name,g.picture).lastInsertRowid);
 s.json({token:tok(u.id),user:pub(u)})}));
app.get('/api/me',auth,wrap((q,s)=>s.json(pub(U(q.uid)))));
app.put('/api/me',auth,wrap((q,s)=>{const{name,avatar,lang}=q.body;
 db.prepare('update users set name=coalesce(?,name),avatar=coalesce(?,avatar),lang=coalesce(?,lang) where id=?').run(name?String(name).slice(0,60):null,avatar&&avatar.length<300000?avatar:null,['ar','fr','en'].includes(lang)?lang:null,q.uid);s.json(pub(U(q.uid)))}));
app.post('/api/plan/upgrade',auth,(q,s)=>s.status(501).json({error:'Billing provider not configured (see README: Subscriptions)'}));
// ---- agents
const AF=b=>[String(b.name||'').slice(0,60),String(b.avatar||'🤖').slice(0,8),String(b.descr||'').slice(0,300),String(b.instructions||'').slice(0,8000),MODELS.includes(b.model)?b.model:MODELS[0],Math.min(2,Math.max(0,isNaN(+b.temp)?.7:+b.temp)),b.public?1:0];
app.get('/api/agents',auth,wrap((q,s)=>s.json(listAgents(q.uid))));
app.post('/api/agents',auth,wrap((q,s)=>{const v=AF(q.body);if(!v[0])return s.status(400).json({error:'Name required'});
 s.json({id:db.prepare('insert into agents(name,avatar,descr,instructions,model,temp,is_public,owner) values(?,?,?,?,?,?,?,?)').run(...v,q.uid).lastInsertRowid})}));
app.put('/api/agents/:id',auth,wrap((q,s)=>{const r=db.prepare('update agents set name=?,avatar=?,descr=?,instructions=?,model=?,temp=?,is_public=? where id=? and owner=?').run(...AF(q.body),q.params.id,q.uid);s.status(r.changes?200:404).json({ok:!!r.changes})}));
app.delete('/api/agents/:id',auth,wrap((q,s)=>{const r=db.prepare('delete from agents where id=? and owner=?').run(q.params.id,q.uid);s.status(r.changes?200:404).json({ok:!!r.changes})}));
// ---- chat
app.post('/api/chat',auth,wrap(async(q,s)=>{const{agent='general',message,fileText,image}=q.body;let cid=q.body.conv;
 const a=getAgent(agent,q.uid);if(!a)return s.status(404).json({error:'Agent not found'});if(!message)return s.status(400).json({error:'Empty message'});
 if(cid&&!db.prepare('select 1 from convs where id=? and uid=?').get(cid,q.uid))return s.status(404).json({error:'Conversation not found'});
 const hist=cid?db.prepare('select role,content from msgs where conv=? order by id desc limit 20').all(cid).reverse().map(m=>({role:m.role,parts:[{text:m.content}]})):[];
 const parts=[{text:(fileText?`[Attached document]\n${String(fileText).slice(0,60000)}\n[End of document]\n\n`:'')+message}];
 if(image?.data&&/^image\//.test(image.mime))parts.push({inlineData:{mimeType:image.mime,data:image.data}});
 const text=await gem({model:a.model,system:a.instructions,history:hist,parts,temp:a.temp});
 if(!cid)cid=db.prepare('insert into convs(uid,agent,title,ts) values(?,?,?,?)').run(q.uid,String(agent),message.slice(0,60),Date.now()).lastInsertRowid;
 const ins=db.prepare('insert into msgs(conv,role,content,agent,ts) values(?,?,?,?,?)');ins.run(cid,'user',message,agent,Date.now());ins.run(cid,'model',text,agent,Date.now());
 log(q.uid,String(agent),'chat');s.json({conv:cid,text})}));
app.get('/api/conversations',auth,wrap((q,s)=>s.json(db.prepare('select id,agent,title,ts from convs where uid=? order by ts desc limit 100').all(q.uid))));
app.get('/api/conversations/:id',auth,wrap((q,s)=>{const c=db.prepare('select * from convs where id=? and uid=?').get(q.params.id,q.uid);if(!c)return s.status(404).json({error:'Not found'});
 s.json({...c,msgs:db.prepare('select role,content from msgs where conv=? order by id').all(c.id)})}));
app.delete('/api/conversations/:id',auth,wrap((q,s)=>{const c=db.prepare('delete from convs where id=? and uid=?').run(q.params.id,q.uid);if(c.changes)db.prepare('delete from msgs where conv=?').run(q.params.id);s.json({ok:true})}));
app.post('/api/upload',auth,up.single('file'),wrap(async(q,s)=>{const f=q.file;if(!f)return s.status(400).json({error:'No file'});const n=f.originalname.toLowerCase();let text;
 if(n.endsWith('.pdf'))text=(await require('pdf-parse')(f.buffer)).text;
 else if(n.endsWith('.docx'))text=(await require('mammoth').extractRawText({buffer:f.buffer})).value;
 else if(n.endsWith('.txt'))text=f.buffer.toString('utf8');else return s.status(415).json({error:'Only PDF, DOCX, TXT'});
 s.json({name:f.originalname,text:text.trim().slice(0,60000)})}));
// ---- orchestrator
app.post('/api/orchestrate/plan',auth,wrap(async(q,s)=>{const task=q.body.task;if(!task)return s.status(400).json({error:'Task required'});const ag=listAgents(q.uid);
 const out=await gem({system:'You are the Orchestrator of a multi-agent system. Split the request into 2-4 subtasks, each assigned to the best agent id from the catalog. Return JSON only: {"steps":[{"agent":"<id>","task":"<self-contained subtask>"}]}. Write subtasks in the user\'s language.',
  parts:[{text:'Catalog:\n'+ag.map(a=>`${a.id}: ${a.name} - ${a.descr||''}`).join('\n')+'\n\nRequest:\n'+task}],json:true,temp:.2});
 let steps;try{steps=JSON.parse(out.replace(/```json|```/g,'')).steps}catch{steps=[]}
 steps=(steps||[]).filter(x=>x&&getAgent(x.agent,q.uid)).slice(0,4);if(!steps.length)steps=[{agent:'general',task}];log(q.uid,'orchestrator','plan');
 s.json({steps:steps.map(x=>{const a=ag.find(y=>y.id===String(x.agent))||ag[0];return{agent:a.id,name:a.name,avatar:a.avatar,task:String(x.task)}})})}));
app.post('/api/orchestrate/run',auth,wrap(async(q,s)=>{const a=getAgent(q.body.agent,q.uid);if(!a)return s.status(404).json({error:'Agent not found'});
 const text=await gem({model:a.model,system:a.instructions,parts:[{text:q.body.task+'\n\n(Context - overall user request: '+q.body.original+')'}],temp:a.temp});log(q.uid,String(a.id),'orchestrated');s.json({text})}));
app.post('/api/orchestrate/synth',auth,wrap(async(q,s)=>{const{task,results=[]}=q.body;
 const text=await gem({model:'gemini-2.5-pro',system:'You are the Orchestrator. Merge the specialist outputs into ONE coherent final answer for the user. Remove duplication, resolve conflicts, keep the user\'s language. Do not mention internal mechanics unless useful.',
  parts:[{text:'Request:\n'+task+'\n\n'+results.map(r=>`## ${r.name}\n${r.output}`).join('\n\n')}]});log(q.uid,'orchestrator','synth');s.json({text})}));
// ---- stats
app.get('/api/stats',auth,wrap((q,s)=>s.json({convs:db.prepare('select count(*) c from convs where uid=?').get(q.uid).c,
 msgs:db.prepare('select count(*) c from msgs where conv in (select id from convs where uid=?)').get(q.uid).c,agents:db.prepare('select count(*) c from agents where owner=?').get(q.uid).c,
 byAgent:db.prepare('select agent,count(*) c from activity where uid=? group by agent order by c desc').all(q.uid),recent:db.prepare('select agent,kind,ts from activity where uid=? order by id desc limit 8').all(q.uid)})));
// ---- Quran (AlQuran Cloud: Uthmani text, Alafasy recitation via Islamic Network CDN)
const cache=new Map();
async function qget(p){if(cache.has(p))return cache.get(p);const r=await fetch('https://api.alquran.cloud/v1'+p);const d=await r.json().catch(()=>({}));
 if(!r.ok||d.code!==200)throw Object.assign(new Error('Quran data source unavailable'),{status:502});cache.set(p,d.data);return d.data}
app.get('/api/quran/surahs',wrap(async(q,s)=>s.json(await qget('/surah'))));
app.get('/api/quran/surah/:n',wrap(async(q,s)=>{const n=+q.params.n;if(!(n>=1&&n<=114))return s.status(400).json({error:'Surah must be 1-114'});
 const tr={ar:'ar.muyassar',fr:'fr.hamidullah',en:'en.sahih'}[q.query.lang]||'en.sahih';const[a,au,t]=await qget(`/surah/${n}/editions/quran-uthmani,ar.alafasy,${tr}`);
 s.json({number:n,name:a.name,englishName:a.englishName,ayahs:a.ayahs.map((x,i)=>({n:x.numberInSurah,ar:x.text,audio:au.ayahs[i].audio,tr:t.ayahs[i].text}))})}));
app.get('/api/quran/progress',auth,wrap((q,s)=>s.json(db.prepare('select surah,ayah from progress where uid=?').all(q.uid))));
app.post('/api/quran/progress',auth,wrap((q,s)=>{const{surah,ayah,done}=q.body;
 if(done)db.prepare('insert or ignore into progress values(?,?,?)').run(q.uid,+surah,+ayah);else db.prepare('delete from progress where uid=? and surah=? and ayah=?').run(q.uid,+surah,+ayah);s.json({ok:true})}));
app.listen(process.env.PORT||3000,()=>console.log('NOUR AI on :'+(process.env.PORT||3000)));
