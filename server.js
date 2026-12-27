'use strict';
const express=require('express'),helmet=require('helmet'),rateLimit=require('express-rate-limit'),Database=require('better-sqlite3'),path=require('path'),fs=require('fs'),crypto=require('crypto'),multer=require('multer');
const app=express();
const db=new Database(process.env.DB_FILE||path.join(__dirname,'karrah.sqlite'));
db.pragma('foreign_keys = ON'); db.pragma('journal_mode = WAL');
const schemaCandidates=[path.join(__dirname,'server','schema.sql'),path.join(__dirname,'schema.sql')];
const schemaPath=schemaCandidates.find(p=>fs.existsSync(p));
if(!schemaPath)throw new Error('Database schema not found. Expected server/schema.sql or schema.sql');
db.exec(fs.readFileSync(schemaPath,'utf8'));
// Additive migrations keep existing installations compatible with the new guided registration fields.
function ensureColumn(table,column,definition){const cols=db.prepare(`PRAGMA table_info(${table})`).all().map(x=>x.name);if(!cols.includes(column))db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`)}
for(const [t,c,d] of [
 ['workers','resume_file','TEXT'],['workers','portfolio_file','TEXT'],['workers','photo_file','TEXT'],['workers','previous_employer_phone','TEXT'],['workers','capacity_amount','REAL'],['workers','capacity_unit','TEXT'],['workers','wage_type','TEXT'],['workers','verification_status',"TEXT DEFAULT 'pending'"],
 ['jobs','work_amount','REAL'],['jobs','work_unit','TEXT'],['jobs','pricing_type','TEXT'],['jobs','nationality_filter',"TEXT DEFAULT 'all'"],['jobs','area_radius_km','REAL DEFAULT 0']
])ensureColumn(t,c,d);
const q=(s,...p)=>db.prepare(s).all(...p),one=(s,...p)=>db.prepare(s).get(...p),run=(s,...p)=>db.prepare(s).run(...p);
const supplierCategories=['آهن‌آلات و فولاد','سیمان و گچ','آجر و بلوک','شن و ماسه و پوکه','سنگ و سرامیک','تأسیسات برقی و مکانیکی','لوله و اتصالات','رنگ و عایق','در و پنجره و شیشه','ابزار و تجهیزات','ماشین‌آلات','چوب و MDF','سایر مصالح'];
const supplierByUser=userId=>one('SELECT * FROM suppliers WHERE user_id=?',userId);

const production=process.env.NODE_ENV==='production';
app.disable('x-powered-by');
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'","'unsafe-inline'","https://unpkg.com"],styleSrc:["'self'","'unsafe-inline'","https://unpkg.com","https://fonts.googleapis.com"],fontSrc:["'self'","https://fonts.gstatic.com","data:"],imgSrc:["'self'","data:","blob:","https:"],connectSrc:["'self'","https:","https://photon.komoot.io","https://router.project-osrm.org"]}},crossOriginResourcePolicy:{policy:'same-origin'}}));
app.use(express.json({limit:'256kb'}));
app.use('/api/',rateLimit({windowMs:60_000,max:100,standardHeaders:true,legacyHeaders:false}));
const fail=(res,status,error)=>res.status(status).json({error});
const validText=(v,max=500)=>typeof v==='string'&&v.trim().length>0&&v.length<=max;
const phoneOk=v=>/^09\d{9}$/.test(String(v||''));
const tokenHash=t=>crypto.createHash('sha256').update(t).digest('hex');
function auth(req,res,next){const raw=(req.headers.authorization||'').replace(/^Bearer\s+/i,'');if(!raw)return fail(res,401,'ابتدا وارد حساب شوید');const s=one('SELECT user_id,expires_at FROM sessions WHERE token_hash=?',tokenHash(raw));if(!s||s.expires_at<Date.now())return fail(res,401,'نشست معتبر نیست؛ دوباره وارد شوید');const u=one('SELECT id AS userId,phone,role,disabled FROM users WHERE id=?',s.user_id);if(!u||u.disabled)return fail(res,401,'حساب غیرفعال است');req.user=u;next()}
const requireRole=role=>(req,res,next)=>req.user.role===role?next():fail(res,403,'دسترسی مجاز نیست');
function jobParticipant(jobId,userId){const j=one('SELECT * FROM jobs WHERE id=?',jobId);if(!j)return null;if(j.user_id===userId)return j;const b=j.selected_bid_id&&one('SELECT worker_user_id FROM bids WHERE id=?',j.selected_bid_id);return b&&b.worker_user_id===userId?j:null}
// Only development OTP is available until a real SMS provider is configured.
app.post('/api/auth/dev-login',(req,res)=>{if(production)return fail(res,404,'ورود آزمایشی در محیط انتشار غیرفعال است');const {phone,role,code}=req.body||{};if(!phoneOk(phone)||!['worker','employer'].includes(role)||code!=='123456')return fail(res,400,'اطلاعات ورود معتبر نیست');let u=one('SELECT * FROM users WHERE phone=?',phone);if(u&&u.role!==role)return fail(res,409,'این شماره با نقش دیگری ثبت شده است');if(!u){const r=run('INSERT INTO users(phone,role) VALUES(?,?)',phone,role);u={id:r.lastInsertRowid,phone,role}}const token=crypto.randomBytes(32).toString('hex');run('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)',tokenHash(token),u.id,Date.now()+30*24*3600*1000);res.json({token,userId:u.id,phone:u.phone,role:u.role,expiresIn:30*24*3600});});
app.get('/api/auth/me',auth,(req,res)=>res.json({userId:req.user.userId,phone:req.user.phone,role:req.user.role}));
app.post('/api/auth/logout',auth,(req,res)=>{const raw=(req.headers.authorization||'').replace(/^Bearer\s+/i,'');run('DELETE FROM sessions WHERE token_hash=?',tokenHash(raw));res.json({ok:true})});
app.get('/api/workers',(req,res)=>{const rows=q(`SELECT w.id,w.user_id AS userId,w.name,w.nationality,w.skill,w.province,w.city,w.area,w.radius,w.wage,w.experience,w.bio,w.verified,COALESCE(AVG(r.score),0) AS rating,COUNT(r.id) AS ratingCount FROM workers w LEFT JOIN ratings r ON r.to_user_id=w.user_id WHERE w.verified=1 GROUP BY w.id ORDER BY w.id DESC`);res.json(rows)});
app.post('/api/workers',auth,requireRole('worker'),(req,res)=>{const d=req.body||{};if(!validText(d.name,100)||!validText(d.skill,80)||!validText(d.province,80)||!validText(d.city,80)||!phoneOk(d.phone||req.user.phone))return fail(res,400,'فیلدهای ضروری یا شماره تماس معتبر نیست');const radius=Number(d.radius??10),wage=Number(d.wage??0);if(!Number.isFinite(radius)||radius<1||radius>300||!Number.isSafeInteger(wage)||wage<0)return fail(res,400,'محدوده یا دستمزد معتبر نیست');const lat=d.lat==null?null:Number(d.lat),lng=d.lng==null?null:Number(d.lng);if((lat!==null&&(!Number.isFinite(lat)||lat< -90||lat>90))||(lng!==null&&(!Number.isFinite(lng)||lng< -180||lng>180)))return fail(res,400,'مختصات معتبر نیست');const prev=d.previousEmployerPhone?String(d.previousEmployerPhone):'';if(prev&&!phoneOk(prev))return fail(res,400,'شماره کارفرمای قبلی معتبر نیست');const nat=d.nationality||'ایرانی',verify=nat==='ایرانی'?'pending':'office_required';run(`INSERT INTO workers(user_id,name,phone,nationality,skill,province,city,area,radius,origin_text,wage,experience,bio,lat,lng,previous_employer_phone,capacity_amount,capacity_unit,wage_type,verification_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET name=excluded.name,phone=excluded.phone,nationality=excluded.nationality,skill=excluded.skill,province=excluded.province,city=excluded.city,area=excluded.area,radius=excluded.radius,origin_text=excluded.origin_text,wage=excluded.wage,experience=excluded.experience,bio=excluded.bio,lat=excluded.lat,lng=excluded.lng,previous_employer_phone=excluded.previous_employer_phone,capacity_amount=excluded.capacity_amount,capacity_unit=excluded.capacity_unit,wage_type=excluded.wage_type,verification_status=excluded.verification_status,verified=0,updated_at=CURRENT_TIMESTAMP`,req.user.userId,d.name.trim(),d.phone||req.user.phone,nat,d.skill,d.province,d.city,d.area||'',radius,d.originText||'',wage,d.experience||'',d.bio||'',lat,lng,prev||null,d.capacityAmount||null,d.capacityUnit||null,d.wageType||null,verify);res.json({ok:true,verificationStatus:verify})});
app.get('/api/workers/me',auth,requireRole('worker'),(req,res)=>res.json(one('SELECT * FROM workers WHERE user_id=?',req.user.userId)||null));
app.get('/api/jobs',(req,res)=>{const uid=(()=>{const t=(req.headers.authorization||'').replace(/^Bearer\s+/i,'');return t&&one('SELECT user_id FROM sessions WHERE token_hash=? AND expires_at>?',tokenHash(t),Date.now())?.user_id})();const role=uid?one('SELECT role FROM users WHERE id=?',uid)?.role:null;const nationality=uid&&role==='worker'?one('SELECT nationality FROM workers WHERE user_id=?',uid)?.nationality:null;const jobs=q("SELECT id,title,skill,province,city,budget,time,description,work_amount AS workAmount,work_unit AS workUnit,pricing_type AS pricingType,nationality_filter AS nationalityFilter,area_radius_km AS areaRadius,status,selected_bid_id AS selectedBid,created_at AS createdAt,user_id AS employerUserId FROM jobs WHERE status IN ('open','assigned') ORDER BY id DESC").filter(j=>!(role==='worker'&&j.nationalityFilter==='iranian_only'&&nationality!=='ایرانی'));for(const j of jobs){j.isOwner=uid===j.employerUserId; const assignedWorker=j.selectedBid&&one('SELECT worker_user_id FROM bids WHERE id=? AND job_id=?',j.selectedBid,j.id); j.isAssignedWorker=!!(uid&&assignedWorker&&assignedWorker.worker_user_id===uid); j.address=(j.isOwner||j.isAssignedWorker)?one('SELECT address FROM jobs WHERE id=?',j.id)?.address:'پس از توافق نهایی نمایش داده می‌شود';j.bids=q('SELECT b.id,b.amount,b.message,b.created_at AS createdAt,w.name AS workerName, w.verified FROM bids b LEFT JOIN workers w ON w.user_id=b.worker_user_id WHERE b.job_id=? ORDER BY b.id DESC',j.id).map(b=>({...b,workerName:b.workerName||'نیروی کار'}));j.selectedBid=j.selectedBid||null;delete j.employerUserId;}res.json(jobs)});
app.post('/api/jobs',auth,requireRole('employer'),(req,res)=>{const d=req.body||{};if(!validText(d.title,120)||!validText(d.skill,80)||!validText(d.province,80)||!validText(d.city,80)||!validText(d.address,500)||!validText(d.employer,100)||!phoneOk(d.phone)||d.phone!==req.user.phone||!Number.isSafeInteger(Number(d.budget))||Number(d.budget)<0)return fail(res,400,'اطلاعات سفارش ناقص یا نامعتبر است');if(!['all','iranian_only'].includes(d.nationalityFilter||'all'))return fail(res,400,'فیلتر تابعیت معتبر نیست');const lat=d.lat==null?null:Number(d.lat),lng=d.lng==null?null:Number(d.lng);if((lat!==null&&(!Number.isFinite(lat)||lat< -90||lat>90))||(lng!==null&&(!Number.isFinite(lng)||lng< -180||lng>180)))return fail(res,400,'مختصات معتبر نیست');const amount=d.workAmount===''||d.workAmount==null?null:Number(d.workAmount),areaRadius=Number(d.areaRadius??0);if(amount!==null&&(!Number.isFinite(amount)||amount<=0))return fail(res,400,'مقدار کار معتبر نیست');if(!Number.isFinite(areaRadius)||areaRadius<0||areaRadius>100)return fail(res,400,'محدوده جغرافیایی معتبر نیست');const r=run('INSERT INTO jobs(user_id,title,skill,province,city,address,budget,time,employer,phone,description,lat,lng,work_amount,work_unit,pricing_type,nationality_filter,area_radius_km) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',req.user.userId,d.title,d.skill,d.province,d.city,d.address,Number(d.budget),d.time||'',d.employer,d.phone,d.description||'',lat,lng,amount,d.workUnit||null,d.pricingType||'مقطوع',d.nationalityFilter||'all',areaRadius);res.json({ok:true,id:r.lastInsertRowid})});
app.post('/api/bids',auth,requireRole('worker'),(req,res)=>{const {jobId,amount,message}=req.body||{},j=one("SELECT id,nationality_filter FROM jobs WHERE id=? AND status='open'",Number(jobId)),worker=one('SELECT id,nationality,verified FROM workers WHERE user_id=?',req.user.userId);if(!j||!Number.isSafeInteger(Number(amount))||Number(amount)<0||!worker||worker.verified!==1)return fail(res,403,'پروفایل نیروی کار هنوز تأیید نشده است یا سفارش و مبلغ معتبر نیست');if(j.nationality_filter==='iranian_only'&&worker.nationality!=='ایرانی')return fail(res,403,'این سفارش فقط برای نیروی ایرانی ثبت شده است');try{run('INSERT INTO bids(job_id,worker_user_id,amount,message) VALUES(?,?,?,?)',j.id,req.user.userId,Number(amount),String(message||'').slice(0,1000));}catch(e){if(String(e.code).includes('CONSTRAINT'))return fail(res,409,'برای این سفارش قبلاً پیشنهاد داده‌اید');throw e}res.json({ok:true})});
app.post('/api/jobs/:id/accept-bid',auth,requireRole('employer'),(req,res)=>{const jobId=Number(req.params.id),bidId=Number(req.body?.bidId),j=one("SELECT * FROM jobs WHERE id=? AND user_id=? AND status='open'",jobId,req.user.userId),b=one('SELECT b.*,u.disabled FROM bids b JOIN users u ON u.id=b.worker_user_id WHERE b.id=? AND b.job_id=?',bidId,jobId);if(!j||!b||b.disabled)return fail(res,404,'سفارش یا پیشنهاد معتبر پیدا نشد');const tx=db.transaction(()=>run("UPDATE jobs SET status='assigned',selected_bid_id=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='open'",bidId,jobId));const result=tx();if(!result.changes)return fail(res,409,'این سفارش هم‌زمان توسط کارفرما تعیین تکلیف شده است');res.json({ok:true})});
app.post('/api/jobs/:id/status',auth,(req,res)=>{const id=Number(req.params.id),status=req.body?.status,j=one('SELECT * FROM jobs WHERE id=?',id);if(!j||!jobParticipant(id,req.user.userId))return fail(res,404,'سفارش پیدا نشد');if(!['completed','cancelled','disputed'].includes(status))return fail(res,400,'وضعیت نامعتبر است');if(status==='cancelled'&&j.status!=='open')return fail(res,409,'فقط سفارش باز قابل لغو است');if(status==='completed'&&j.status!=='assigned')return fail(res,409,'فقط سفارش توافق‌شده قابل تکمیل است');if(status==='disputed'&&j.status!=='assigned')return fail(res,409,'فقط سفارش توافق‌شده قابل ارجاع به اختلاف است');const r=run('UPDATE jobs SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status=?',status,id,j.status);if(!r.changes)return fail(res,409,'وضعیت سفارش تغییر کرده است؛ صفحه را تازه‌سازی کنید');res.json({ok:true})});
app.get('/api/jobs/:id/messages',auth,(req,res)=>{if(!jobParticipant(Number(req.params.id),req.user.userId))return fail(res,403,'فقط طرفین توافق به پیام‌ها دسترسی دارند');res.json(q('SELECT id,sender_user_id AS senderUserId,body,created_at AS createdAt FROM messages WHERE job_id=? ORDER BY id',Number(req.params.id)))});
app.post('/api/jobs/:id/messages',auth,(req,res)=>{const id=Number(req.params.id),body=String(req.body?.body||'').trim();if(!jobParticipant(id,req.user.userId))return fail(res,403,'فقط طرفین توافق می‌توانند پیام بدهند');if(!body||body.length>2000)return fail(res,400,'متن پیام باید بین ۱ تا ۲۰۰۰ نویسه باشد');run('INSERT INTO messages(job_id,sender_user_id,body) VALUES(?,?,?)',id,req.user.userId,body);res.json({ok:true})});
app.post('/api/jobs/:id/complaints',auth,(req,res)=>{const id=Number(req.params.id),reason=String(req.body?.reason||'').trim(),job=jobParticipant(id,req.user.userId);if(!job)return fail(res,403,'فقط طرفین سفارش می‌توانند گزارش ثبت کنند');if(job.status!=='assigned')return fail(res,409,'ثبت اختلاف فقط برای سفارش توافق‌شده امکان‌پذیر است');if(reason.length<10||reason.length>2000)return fail(res,400,'شرح گزارش باید بین ۱۰ تا ۲۰۰۰ نویسه باشد');run('INSERT INTO complaints(job_id,reporter_user_id,reason) VALUES(?,?,?)',id,req.user.userId,reason);run("UPDATE jobs SET status='disputed' WHERE id=?",id);res.json({ok:true})});
app.post('/api/jobs/:id/ratings',auth,(req,res)=>{const id=Number(req.params.id),score=Number(req.body?.score),comment=String(req.body?.comment||'').slice(0,1000),j=one("SELECT * FROM jobs WHERE id=? AND status='completed'",id);if(!j||!jobParticipant(id,req.user.userId)||!Number.isInteger(score)||score<1||score>5)return fail(res,400,'امتیازدهی معتبر نیست یا سفارش تکمیل نشده');const b=one('SELECT worker_user_id FROM bids WHERE id=?',j.selected_bid_id);const to=j.user_id===req.user.userId?b?.worker_user_id:j.user_id;if(!to||to===req.user.userId)return fail(res,400,'گیرنده امتیاز معتبر نیست');try{run('INSERT INTO ratings(job_id,from_user_id,to_user_id,score,comment) VALUES(?,?,?,?,?)',id,req.user.userId,to,score,comment)}catch(e){return fail(res,409,'برای این سفارش قبلاً امتیاز ثبت کرده‌اید')}res.json({ok:true})});
// Private uploads: memory staging, signature sniffing, random server filenames; never served statically.
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:5*1024*1024,files:9},fileFilter:(req,file,cb)=>['image/jpeg','image/png','application/pdf'].includes(file.mimetype)?cb(null,true):cb(new Error('فقط JPG، PNG یا PDF مجاز است'))});
const uploadDir=process.env.UPLOAD_DIR||path.join(__dirname,'private_uploads');fs.mkdirSync(uploadDir,{recursive:true,mode:0o700});
function sniff(buf){if(buf.subarray(0,3).equals(Buffer.from([0xff,0xd8,0xff])))return 'jpg';if(buf.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])))return 'png';if(buf.subarray(0,5).toString()==='%PDF-')return 'pdf';return null}
app.post('/api/workers/documents',auth,requireRole('worker'),upload.fields([{name:'identity',maxCount:1},{name:'skill',maxCount:1},{name:'resume',maxCount:1},{name:'portfolio',maxCount:5},{name:'photo',maxCount:1}]),(req,res)=>{const w=one('SELECT id,nationality FROM workers WHERE user_id=?',req.user.userId);if(!w)return fail(res,400,'ابتدا پروفایل بسازید');const saved={};for(const key of ['identity','skill','resume','portfolio','photo']){const files=req.files?.[key]||[];if(key==='photo'&&files.some(f=>!['image/jpeg','image/png'].includes(f.mimetype)))return fail(res,400,'عکس پرسنلی باید JPG یا PNG باشد');for(const f of files){const ext=sniff(f.buffer);if(!ext)return fail(res,400,'محتوای فایل با نوع مجاز مطابقت ندارد');const name=crypto.randomUUID()+'.'+ext;fs.writeFileSync(path.join(uploadDir,name),f.buffer,{mode:0o600,flag:'wx'});(saved[key]??=[]).push(name);}}if(w.nationality!=='ایرانی'&&!saved.photo?.length&&!one('SELECT photo_file FROM workers WHERE user_id=? AND photo_file IS NOT NULL',req.user.userId))return fail(res,400,'برای اتباع، بارگذاری عکس پرسنلی الزامی است');const vals=[saved.identity?.[0]||null,saved.skill?.[0]||null,saved.resume?.[0]||null,saved.portfolio?.join(',')||null,saved.photo?.[0]||null];run(`UPDATE workers SET identity_file=COALESCE(?,identity_file),skill_file=COALESCE(?,skill_file),resume_file=COALESCE(?,resume_file),portfolio_file=COALESCE(?,portfolio_file),photo_file=COALESCE(?,photo_file),verified=0,verification_status=CASE WHEN nationality='ایرانی' THEN 'pending' ELSE 'office_required' END WHERE user_id=?`,...vals,req.user.userId);res.json({ok:true,verificationStatus:w.nationality==='ایرانی'?'pending':'office_required',message:w.nationality==='ایرانی'?'مدارک خصوصی ذخیره شد و در انتظار بررسی است':'برای اتباع، مراجعه حضوری به دفتر راهکار جهت تطبیق اصل مدارک الزامی است'})});
// Admin account bootstrap is available only with a one-time deployment secret.
app.post('/api/admin/bootstrap',(req,res)=>{if(one("SELECT id FROM users WHERE role='admin'"))return fail(res,409,'حساب مدیر قبلاً ساخته شده است؛ با OTP وارد شوید');const secret=process.env.ADMIN_BOOTSTRAP_SECRET;if(!secret||req.get('x-bootstrap-secret')!==secret)return fail(res,403,'اجازه دسترسی ندارید');const phone=req.body?.phone;if(!phoneOk(phone))return fail(res,400,'شماره موبایل معتبر نیست');let u=one('SELECT * FROM users WHERE phone=?',phone);if(u&&u.role!=='admin')return fail(res,409,'این شماره قبلاً با نقش دیگری ثبت شده است');if(!u){const r=run("INSERT INTO users(phone,role) VALUES(?,'admin')",phone);u={id:r.lastInsertRowid,phone,role:'admin'}}const token=crypto.randomBytes(32).toString('hex');run('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)',tokenHash(token),u.id,Date.now()+8*3600*1000);res.json({ok:true,token,userId:u.id,phone:u.phone,role:'admin',expiresIn:8*3600})});
app.get('/api/admin/overview',auth,requireRole('admin'),(req,res)=>res.json({users:one('SELECT COUNT(*) n FROM users').n,workers:one('SELECT COUNT(*) n FROM workers').n,jobs:one('SELECT COUNT(*) n FROM jobs').n,pendingDocuments:one('SELECT COUNT(*) n FROM workers WHERE (identity_file IS NOT NULL OR skill_file IS NOT NULL OR resume_file IS NOT NULL OR portfolio_file IS NOT NULL OR photo_file IS NOT NULL) AND verified=0').n,openComplaints:one("SELECT COUNT(*) n FROM complaints WHERE status='open'").n}));
app.get('/api/admin/workers/pending',auth,requireRole('admin'),(req,res)=>res.json(q('SELECT id,user_id AS userId,name,phone,skill,city,nationality,verification_status AS verificationStatus,identity_file AS identityFile,skill_file AS skillFile,resume_file AS resumeFile,portfolio_file AS portfolioFile,photo_file AS photoFile FROM workers WHERE verified=0 ORDER BY id')));
app.get('/api/admin/documents/:kind/:workerId',auth,requireRole('admin'),(req,res)=>{const map={identity:'identity_file',skill:'skill_file',resume:'resume_file',portfolio:'portfolio_file',photo:'photo_file'};const col=map[req.params.kind]||null;if(!col)return fail(res,400,'نوع سند معتبر نیست');const w=one(`SELECT ${col} AS file FROM workers WHERE id=?`,Number(req.params.workerId));if(!w?.file)return fail(res,404,'سند پیدا نشد');const files=String(w.file).split(',');const ix=req.params.kind==='portfolio'?Math.max(0,Number(req.query.index)||0):0;const name=files[ix];if(!name)return fail(res,404,'فایل پیدا نشد');const file=path.join(uploadDir,path.basename(name));if(!fs.existsSync(file))return fail(res,404,'فایل موجود نیست');res.setHeader('Cache-Control','no-store');res.download(file,`${req.params.kind}-${req.params.workerId}-${ix+1}.${path.extname(file).slice(1)}`)});
app.post('/api/admin/workers/:id/verify',auth,requireRole('admin'),(req,res)=>{const id=Number(req.params.id),worker=one('SELECT nationality FROM workers WHERE id=?',id);if(!worker)return fail(res,404,'پروفایل پیدا نشد');const verified=req.body?.verified?1:0;if(verified&&worker.nationality!=='ایرانی'&&req.body?.officeChecked!==true)return fail(res,409,'تأیید نیروی اتباع فقط پس از مراجعه حضوری و تطبیق اصل مدارک امکان‌پذیر است');const status=verified?'verified':(worker.nationality==='ایرانی'?'rejected':'office_required');run('UPDATE workers SET verified=?,verification_status=? WHERE id=?',verified,status,id);run('INSERT INTO admin_audit(admin_user_id,action,target_type,target_id,details) VALUES(?,?,?,?,?)',req.user.userId,'verify_worker','worker',id,JSON.stringify({verified:!!verified,officeChecked:req.body?.officeChecked===true}));res.json({ok:true})});
app.get('/api/admin/complaints',auth,requireRole('admin'),(req,res)=>res.json(q("SELECT * FROM complaints WHERE status='open' ORDER BY id")));
app.post('/api/admin/complaints/:id/resolve',auth,requireRole('admin'),(req,res)=>{const r=run("UPDATE complaints SET status='resolved' WHERE id=? AND status='open'",Number(req.params.id));if(!r.changes)return fail(res,404,'گزارش پیدا نشد');run('INSERT INTO admin_audit(admin_user_id,action,target_type,target_id) VALUES(?,?,?,?)',req.user.userId,'resolve_complaint','complaint',Number(req.params.id));res.json({ok:true})});

// Production integrations: Kavenegar OTP and Zarinpal v4 payment.
const publicBase=(process.env.PUBLIC_BASE_URL||process.env.RENDER_EXTERNAL_URL||'').replace(/\/$/,'');
const otpPepper=process.env.OTP_PEPPER||process.env.ADMIN_BOOTSTRAP_SECRET||'development-only-change-me';
const zarinSandbox=process.env.ZARINPAL_SANDBOX==='true';
const zarinApi=(process.env.ZARINPAL_API_BASE|| (zarinSandbox?'https://sandbox.zarinpal.com/pg/v4/payment':'https://api.zarinpal.com/pg/v4/payment')).replace(/\/$/,'');
const zarinPay=(process.env.ZARINPAL_PAY_BASE|| (zarinSandbox?'https://sandbox.zarinpal.com/pg/StartPay/':'https://www.zarinpal.com/pg/StartPay/'));
const otpDigest=(phone,code)=>crypto.createHmac('sha256',otpPepper).update(`${phone}:${code}`).digest('hex');
async function sendIranPayamakOtp(phone,code){
 const key=process.env.IRANPAYAMAK_API_KEY;
 if(!key)throw new Error('کلید ایران‌پیامک تنظیم نشده است');

 const r=await fetch('https://api.iranpayamak.com/ws/v1/sms/pattern',{
  method:'POST',
  headers:{
   'Content-Type':'application/json',
   'Api-Key':key
  },
  body:JSON.stringify({
   code:'7kFCqkl0CS',
   attributes:{var1:String(code)},
   recipient:phone,
   line_number:'90008361',
   number_format:'english'
  }),
  signal:AbortSignal.timeout(15000)
 });

 const data=await r.text();
 if(!r.ok){
  console.error('IranPayamak error:',r.status,data);
  throw new Error('ارسال پیامک توسط ایران‌پیامک تأیید نشد');
 }
}{
 const key=process.env.KAVENEGAR_API_KEY,template=process.env.KAVENEGAR_OTP_TEMPLATE;
 if(!key||!template)throw new Error('درگاه پیامک تنظیم نشده است');
 const url=new URL(`https://api.kavenegar.com/v1/${encodeURIComponent(key)}/verify/lookup.json`);
 url.searchParams.set('receptor',phone);url.searchParams.set('token',code);url.searchParams.set('template',template);
 const r=await fetch(url,{signal:AbortSignal.timeout(12000)});const data=await r.json();
 const status=Number(data?.return?.status);
 if(!r.ok||status!==200||!Array.isArray(data?.entries)||data.entries.length===0)throw new Error('ارسال پیامک توسط ارائه‌دهنده تأیید نشد');
}
const otpIpLimiter=rateLimit({windowMs:15*60*1000,max:10,standardHeaders:true,legacyHeaders:false,message:{error:'درخواست‌های ورود از این اتصال بیش از حد مجاز است'}});
app.post('/api/auth/request-otp',otpIpLimiter,async(req,res)=>{
 try{
  const {phone,role}=req.body||{};
  if(!phoneOk(phone)||!['worker','employer','admin'].includes(role))return fail(res,400,'شماره یا نوع حساب معتبر نیست');
  const existing=one('SELECT id,role,disabled FROM users WHERE phone=?',phone);
  if(existing&&existing.disabled)return fail(res,403,'حساب غیرفعال است');
  if(existing&&existing.role!==role)return fail(res,409,'این شماره با نقش دیگری ثبت شده است');
  if(role==='admin'&&!existing)return fail(res,403,'حساب مدیر باید ابتدا توسط مالک سامانه ایجاد شود');
  const now=Date.now();
  const recent=one("SELECT COUNT(*) n,MAX(last_sent_at) last FROM otp_challenges WHERE phone=? AND created_at>=datetime('now','-1 hour')",phone);
  if(recent.n>=5)return fail(res,429,'سقف درخواست کد برای این شماره تکمیل شده است');
  if(recent.last&&now-recent.last<60000)return fail(res,429,'برای ارسال کد جدید یک دقیقه صبر کنید');
  const code=String(crypto.randomInt(100000,1000000));
  if(production){
 if(!process.env.IRANPAYAMAK_API_KEY||!process.env.OTP_PEPPER)return fail(res,503,'تنظیمات پیامک و OTP کامل نیست');
 await sendIranPayamakOtp(phone,code);
} else if(process.env.IRANPAYAMAK_API_KEY) {
 await sendIranPayamakOtp(phone,code);
}{
   if(!process.env.KAVENEGAR_API_KEY||!process.env.KAVENEGAR_OTP_TEMPLATE||!process.env.OTP_PEPPER)return fail(res,503,'تنظیمات پیامک و OTP کامل نیست');
   await sendKavenegarOtp(phone,code);
  } else if(process.env.KAVENEGAR_API_KEY&&process.env.KAVENEGAR_OTP_TEMPLATE) await sendKavenegarOtp(phone,code);
  run('UPDATE otp_challenges SET consumed=1 WHERE phone=? AND consumed=0',phone);
  run('INSERT INTO otp_challenges(phone,role,code_hash,expires_at,last_sent_at) VALUES(?,?,?,?,?)',phone,role,otpDigest(phone,code),now+5*60*1000,now);
  res.json({ok:true,expiresIn:300,...(!production&&!process.env.KAVENEGAR_API_KEY?{developmentCode:code}: {})});
 }catch(e){console.error('OTP request failed:',e.message);return fail(res,502,'ارسال کد ورود ناموفق بود؛ تنظیمات سرویس پیامک را بررسی کنید')}
});
const otpVerifyLimiter=rateLimit({windowMs:15*60*1000,max:20,standardHeaders:true,legacyHeaders:false,message:{error:'تعداد تلاش‌های ورود بیش از حد مجاز است'}});
app.post('/api/auth/verify-otp',otpVerifyLimiter,(req,res)=>{
 const {phone,role,code}=req.body||{};
 if(!phoneOk(phone)||!['worker','employer','admin'].includes(role)||!/^\d{6}$/.test(String(code||'')))return fail(res,400,'اطلاعات ورود معتبر نیست');
 const c=one('SELECT * FROM otp_challenges WHERE phone=? AND role=? AND consumed=0 ORDER BY id DESC LIMIT 1',phone,role);
 if(!c||c.expires_at<Date.now()||c.attempts>=5)return fail(res,400,'کد ورود منقضی یا نامعتبر است');
 if(!crypto.timingSafeEqual(Buffer.from(c.code_hash),Buffer.from(otpDigest(phone,String(code))))){
  run('UPDATE otp_challenges SET attempts=attempts+1 WHERE id=?',c.id);return fail(res,400,'کد ورود اشتباه است');
 }
 run('UPDATE otp_challenges SET consumed=1 WHERE id=?',c.id);
 let u=one('SELECT * FROM users WHERE phone=?',phone);
 if(u&&u.role!==role)return fail(res,409,'این شماره با نقش دیگری ثبت شده است');
 if(!u){const r=run('INSERT INTO users(phone,role) VALUES(?,?)',phone,role);u={id:r.lastInsertRowid,phone,role}}
 const token=crypto.randomBytes(32).toString('hex'),hours=role==='admin'?8:24*30;
 run('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)',tokenHash(token),u.id,Date.now()+hours*3600*1000);
 res.json({token,userId:u.id,phone:u.phone,role:u.role,expiresIn:hours*3600});
});

// Customer payment for an assigned job. The accepted bid is the source of truth for amount.
app.post('/api/jobs/:id/payment/request',auth,requireRole('employer'),async(req,res)=>{
 let paymentId=null;
 try{
  if(!process.env.ZARINPAL_MERCHANT_ID||!publicBase)return fail(res,503,'درگاه پرداخت یا نشانی عمومی سامانه تنظیم نشده است');
  const id=Number(req.params.id),job=one("SELECT * FROM jobs WHERE id=? AND user_id=? AND status='assigned'",id,req.user.userId);
  if(!job||!job.selected_bid_id)return fail(res,404,'سفارش توافق‌شده پیدا نشد');
  const bid=one('SELECT worker_user_id,amount FROM bids WHERE id=? AND job_id=?',job.selected_bid_id,id);
  if(!bid||bid.amount<=0||bid.amount>1000000000000)return fail(res,400,'مبلغ پیشنهاد معتبر نیست یا از سقف مجاز بیشتر است');
  const already=one("SELECT id,status FROM payments WHERE job_id=? AND status IN ('pending','paid','settled') ORDER BY id DESC LIMIT 1",id);
  if(already)return fail(res,409,already.status==='pending'?'پرداخت در انتظار تکمیل است':'برای این سفارش قبلاً پرداخت ثبت شده است');
  const ins=run("INSERT INTO payments(job_id,payer_user_id,payee_user_id,amount,currency,status) VALUES(?,?,?,?,'IRT','pending')",id,req.user.userId,bid.worker_user_id,bid.amount);
  paymentId=ins.lastInsertRowid;
  const callback=`${publicBase}/api/payments/zarinpal/callback`;
  const payload={merchant_id:process.env.ZARINPAL_MERCHANT_ID,amount:bid.amount*10,currency:'IRR',description:`پرداخت سفارش راهکار #${id}`,callback_url:callback,metadata:{mobile:req.user.phone,order_id:String(paymentId)}};
  const r=await fetch(`${zarinApi}/request.json`,{method:'POST',headers:{'content-type':'application/json','accept':'application/json'},body:JSON.stringify(payload),signal:AbortSignal.timeout(15000)});
  const data=await r.json();const code=Number(data?.data?.code),authority=data?.data?.authority;
  if(!r.ok||code!==100||!authority){run("UPDATE payments SET status='failed' WHERE id=?",paymentId);console.error('Zarinpal request rejected',data?.errors||data?.data);return fail(res,502,'درخواست پرداخت توسط درگاه پذیرفته نشد')}
  run('UPDATE payments SET authority=? WHERE id=?',authority,paymentId);
  res.json({ok:true,paymentId,paymentUrl:zarinPay+encodeURIComponent(authority),amount:bid.amount,currency:'IRT'});
 }catch(e){if(paymentId!==null)run("UPDATE payments SET status='failed' WHERE id=? AND status='pending'",paymentId);console.error('Payment request failed:',e.message);return fail(res,502,'ارتباط با درگاه پرداخت برقرار نشد')}
});
app.get('/api/payments/zarinpal/callback',async(req,res)=>{
 const authority=String(req.query.Authority||''),status=String(req.query.Status||'');
 const p=one('SELECT * FROM payments WHERE authority=?',authority);
 const result=(ok,ref='')=>res.redirect(`/payment-result.html?status=${ok?'success':'failed'}&ref=${encodeURIComponent(ref)}&payment=${p?.id||''}`);
 if(!p)return res.status(404).send('تراکنش پیدا نشد');
 if(p.status==='paid'||p.status==='settled')return result(true,p.ref_id||'');
 if(status!=='OK') {run("UPDATE payments SET status='failed' WHERE id=? AND status='pending'",p.id);return result(false)}
 try{
  const r=await fetch(`${zarinApi}/verify.json`,{method:'POST',headers:{'content-type':'application/json','accept':'application/json'},body:JSON.stringify({merchant_id:process.env.ZARINPAL_MERCHANT_ID,amount:p.amount*10,authority}),signal:AbortSignal.timeout(15000)});
  const data=await r.json(),code=Number(data?.data?.code),ref=String(data?.data?.ref_id||'');
  if(r.ok&&(code===100||code===101)&&ref){
   const tx=db.transaction(()=>{const current=one('SELECT status FROM payments WHERE id=?',p.id);if(['pending','failed'].includes(current.status))run("UPDATE payments SET status='paid',ref_id=?,paid_at=CURRENT_TIMESTAMP WHERE id=? AND status IN ('pending','failed')",ref,p.id)});
   tx();return result(true,ref);
  }
  run("UPDATE payments SET status='failed' WHERE id=? AND status='pending'",p.id);console.error('Zarinpal verify rejected',data?.errors||data?.data);return result(false);
 }catch(e){console.error('Payment verification failed:',e.message);return result(false)}
});
app.get('/api/payments/mine',auth,(req,res)=>{
 const rows=q(`SELECT p.id,p.job_id AS jobId,p.amount,p.currency,p.status,p.ref_id AS refId,p.created_at AS createdAt,p.paid_at AS paidAt,
  CASE WHEN p.payer_user_id=? THEN 'payer' ELSE 'payee' END AS relation FROM payments p
  WHERE p.payer_user_id=? OR p.payee_user_id=? ORDER BY p.id DESC`,req.user.userId,req.user.userId,req.user.userId);
 res.json(rows);
});
app.get('/api/admin/payments',auth,requireRole('admin'),(req,res)=>res.json(q(`SELECT p.*,u.phone AS payerPhone,v.phone AS workerPhone FROM payments p JOIN users u ON u.id=p.payer_user_id JOIN users v ON v.id=p.payee_user_id ORDER BY p.id DESC LIMIT 200`)));
app.post('/api/admin/payments/:id/settle',auth,requireRole('admin'),(req,res)=>{
 const id=Number(req.params.id),ref=String(req.body?.payoutReference||'').trim(),note=String(req.body?.note||'').slice(0,500);
 if(!ref||ref.length>120)return fail(res,400,'شناسه پیگیری واریز الزامی است');
 const p=one("SELECT * FROM payments WHERE id=? AND status='paid'",id);
 if(!p)return fail(res,404,'پرداخت موفقِ تسویه‌نشده پیدا نشد');
 try{
  const tx=db.transaction(()=>{run("INSERT INTO settlements(payment_id,admin_user_id,amount,payout_reference,note) VALUES(?,?,?,?,?)",id,req.user.userId,p.amount,ref,note);run("UPDATE payments SET status='settled',settled_at=CURRENT_TIMESTAMP WHERE id=? AND status='paid'",id);run('INSERT INTO admin_audit(admin_user_id,action,target_type,target_id,details) VALUES(?,?,?,?,?)',req.user.userId,'settle','payment',id,JSON.stringify({payoutReference:ref,amount:p.amount}))});
  tx();res.json({ok:true});
 }catch(e){return fail(res,409,'این پرداخت قبلاً تسویه یا ثبت شده است')}
});
app.get('/api/admin/settlements',auth,requireRole('admin'),(req,res)=>res.json(q(`SELECT s.*,p.job_id AS jobId,u.phone AS workerPhone FROM settlements s JOIN payments p ON p.id=s.payment_id JOIN users u ON u.id=p.payee_user_id ORDER BY s.id DESC LIMIT 200`)));


// Public supplier catalogue. Comparison is normalized by product title/category/brand/unit; prices remain supplier-specific.
app.get('/api/suppliers/products',(req,res)=>{const term=String(req.query.q||'').trim().slice(0,100),category=String(req.query.category||'').slice(0,80),city=String(req.query.city||'').slice(0,80);let sql=`SELECT p.id,p.category,p.title,p.brand,p.manufacturer,p.model,p.specification,p.unit,p.price,p.stock_status AS stockStatus,p.min_order AS minOrder,p.province,p.city,p.delivery_days AS deliveryDays,p.shipping_note AS shippingNote,p.invoice_available AS invoiceAvailable,p.product_auth_status AS productAuthStatus,p.price_updated_at AS priceUpdatedAt,s.id AS supplierId,s.business_name AS supplierName,s.identity_status AS identityStatus,s.business_status AS businessStatus,s.authenticity_status AS supplierAuthenticityStatus,s.rating,s.rating_count AS ratingCount FROM supplier_products p JOIN suppliers s ON s.id=p.supplier_id WHERE p.active=1 AND s.identity_status='verified' AND s.business_status='verified' AND s.authenticity_status='verified'`;const args=[];if(term){sql+=' AND (p.title LIKE ? OR p.brand LIKE ? OR p.manufacturer LIKE ? OR p.model LIKE ?)';args.push(`%${term}%`,`%${term}%`,`%${term}%`,`%${term}%`)}if(category){sql+=' AND p.category=?';args.push(category)}if(city){sql+=' AND p.city=?';args.push(city)}sql+=' ORDER BY p.title,p.price ASC LIMIT 250';res.json(q(sql,...args))});
app.get('/api/suppliers/products/:id/compare',(req,res)=>{const id=Number(req.params.id),base=one('SELECT * FROM supplier_products WHERE id=? AND active=1',id);if(!base)return fail(res,404,'محصول پیدا نشد');const rows=q(`SELECT p.id,p.category,p.title,p.brand,p.manufacturer,p.model,p.specification,p.unit,p.price,p.stock_status AS stockStatus,p.min_order AS minOrder,p.province,p.city,p.delivery_days AS deliveryDays,p.shipping_note AS shippingNote,p.invoice_available AS invoiceAvailable,p.product_auth_status AS productAuthStatus,p.price_updated_at AS priceUpdatedAt,s.id AS supplierId,s.business_name AS supplierName,s.identity_status AS identityStatus,s.business_status AS businessStatus,s.authenticity_status AS supplierAuthenticityStatus,s.rating,s.rating_count AS ratingCount FROM supplier_products p JOIN suppliers s ON s.id=p.supplier_id WHERE p.active=1 AND p.category=? AND p.title=? AND COALESCE(p.brand,'')=COALESCE(?,'') AND COALESCE(p.model,'')=COALESCE(?,'') AND p.unit=? AND p.specification=? AND s.identity_status='verified' AND s.business_status='verified' AND s.authenticity_status='verified' ORDER BY p.price ASC LIMIT 5`,base.category,base.title,base.brand,base.model,base.unit,base.specification);res.json(rows)});
app.get('/api/suppliers/categories',(req,res)=>res.json(supplierCategories));
app.get('/api/suppliers/me',auth,requireRole('employer'),(req,res)=>res.json(supplierByUser(req.user.userId)||null));
app.post('/api/suppliers/documents',auth,requireRole('employer'),upload.fields([{name:'identity',maxCount:1},{name:'business',maxCount:1},{name:'license',maxCount:1},{name:'representation',maxCount:1}]),(req,res)=>{const s=supplierByUser(req.user.userId);if(!s)return fail(res,400,'ابتدا اطلاعات تأمین‌کننده را ثبت کنید');let count=0;for(const kind of ['identity','business','license','representation'])for(const f of req.files?.[kind]||[]){const ext=sniff(f.buffer);if(!ext)return fail(res,400,'محتوای فایل معتبر نیست');const name=crypto.randomUUID()+'.'+ext;fs.writeFileSync(path.join(uploadDir,name),f.buffer,{mode:0o600,flag:'wx'});run('INSERT INTO supplier_documents(supplier_id,document_type,file_name,original_name,mime_type) VALUES(?,?,?,?,?)',s.id,kind,name,f.originalname,f.mimetype);count++}if(!count)return fail(res,400,'حداقل یک مدرک بارگذاری کنید');run("UPDATE suppliers SET identity_status='pending',business_status='pending',authenticity_status='pending',updated_at=CURRENT_TIMESTAMP WHERE id=?",s.id);res.json({ok:true,uploaded:count})});
app.get('/api/admin/suppliers/:id/documents',auth,requireRole('admin'),(req,res)=>res.json(q('SELECT id,document_type AS documentType,original_name AS originalName,mime_type AS mimeType,created_at AS createdAt FROM supplier_documents WHERE supplier_id=? ORDER BY id',Number(req.params.id))));
app.get('/api/admin/suppliers/documents/:docId',auth,requireRole('admin'),(req,res)=>{const d=one('SELECT * FROM supplier_documents WHERE id=?',Number(req.params.docId));if(!d)return fail(res,404,'مدرک پیدا نشد');const file=path.join(uploadDir,path.basename(d.file_name));if(!fs.existsSync(file))return fail(res,404,'فایل موجود نیست');res.setHeader('Cache-Control','no-store');res.download(file,d.original_name||'supplier-document')});
app.post('/api/suppliers',auth,requireRole('employer'),(req,res)=>{const d=req.body||{};for(const k of ['businessName','province','city','address','phone'])if(!validText(d[k],k==='address'?500:120))return fail(res,400,'اطلاعات ضروری تأمین‌کننده ناقص است');if(!phoneOk(d.phone))return fail(res,400,'شماره تماس معتبر نیست');if(d.nationalId&&!/^\d{10,12}$/.test(String(d.nationalId)))return fail(res,400,'شناسه ملی معتبر نیست');const old=supplierByUser(req.user.userId);if(old){run(`UPDATE suppliers SET business_name=?,business_type=?,national_id=?,registration_no=?,license_no=?,province=?,city=?,address=?,phone=?,website=?,identity_status='pending',business_status='pending',authenticity_status='pending',updated_at=CURRENT_TIMESTAMP WHERE user_id=?`,d.businessName,d.businessType||'store',d.nationalId||null,d.registrationNo||null,d.licenseNo||null,d.province,d.city,d.address,d.phone,d.website||null,req.user.userId)}else{run(`INSERT INTO suppliers(user_id,business_name,business_type,national_id,registration_no,license_no,province,city,address,phone,website) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,req.user.userId,d.businessName,d.businessType||'store',d.nationalId||null,d.registrationNo||null,d.licenseNo||null,d.province,d.city,d.address,d.phone,d.website||null)}res.json({ok:true,status:'pending',message:'درخواست تأمین‌کننده ثبت شد و پس از بررسی مدیریت فعال می‌شود.'})});
app.post('/api/suppliers/products',auth,requireRole('employer'),(req,res)=>{const s=supplierByUser(req.user.userId);if(!s||s.identity_status!=='verified'||s.business_status!=='verified'||s.authenticity_status!=='verified')return fail(res,403,'ابتدا هویت و کسب‌وکار تأمین‌کننده باید تأیید شود');const d=req.body||{};if(!supplierCategories.includes(d.category)||!validText(d.title,160)||!validText(d.unit,30)||!validText(d.province,80)||!validText(d.city,80))return fail(res,400,'مشخصات محصول ناقص است');const price=Number(d.price),minOrder=Number(d.minOrder||1),delivery=d.deliveryDays===''||d.deliveryDays==null?null:Number(d.deliveryDays);if(!Number.isSafeInteger(price)||price<0||!Number.isFinite(minOrder)||minOrder<=0||(delivery!==null&&(!Number.isInteger(delivery)||delivery<0||delivery>365)))return fail(res,400,'قیمت، حداقل سفارش یا زمان تحویل معتبر نیست');const r=run(`INSERT INTO supplier_products(supplier_id,category,title,brand,manufacturer,model,sku,specification,unit,price,stock_status,min_order,province,city,delivery_days,shipping_note,product_origin,standard_code,batch_no,invoice_available,product_auth_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,s.id,d.category,d.title,d.brand||null,d.manufacturer||null,d.model||null,d.sku||null,d.specification||'',d.unit,price,d.stockStatus||'available',minOrder,d.province,d.city,delivery,d.shippingNote||null,d.productOrigin||null,d.standardCode||null,d.batchNo||null,d.invoiceAvailable?1:0,'unverified');res.json({ok:true,id:r.lastInsertRowid,productAuthStatus:'unverified'})});
app.get('/api/suppliers/my-products',auth,requireRole('employer'),(req,res)=>{const s=supplierByUser(req.user.userId);res.json(s?q('SELECT * FROM supplier_products WHERE supplier_id=? ORDER BY id DESC',s.id):[])});
app.post('/api/suppliers/products/:id/price',auth,requireRole('employer'),(req,res)=>{const s=supplierByUser(req.user.userId),id=Number(req.params.id),price=Number(req.body?.price);if(!s||!Number.isSafeInteger(price)||price<0)return fail(res,400,'قیمت معتبر نیست');const r=run('UPDATE supplier_products SET price=?,price_updated_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND supplier_id=?',price,id,s.id);if(!r.changes)return fail(res,404,'محصول پیدا نشد');res.json({ok:true})});
app.get('/api/admin/suppliers/pending',auth,requireRole('admin'),(req,res)=>res.json(q(`SELECT s.*,u.phone AS accountPhone FROM suppliers s JOIN users u ON u.id=s.user_id WHERE s.identity_status='pending' OR s.business_status='pending' ORDER BY s.id`)));
app.post('/api/admin/suppliers/:id/verify',auth,requireRole('admin'),(req,res)=>{const id=Number(req.params.id),d=req.body||{},s=one('SELECT * FROM suppliers WHERE id=?',id);if(!s)return fail(res,404,'تأمین‌کننده پیدا نشد');const allowed=['verified','rejected','suspended'];if(!allowed.includes(d.identityStatus)||!allowed.includes(d.businessStatus)||!['verified','rejected','pending'].includes(d.authenticityStatus))return fail(res,400,'وضعیت تأیید نامعتبر است');run('UPDATE suppliers SET identity_status=?,business_status=?,authenticity_status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',d.identityStatus,d.businessStatus,d.authenticityStatus,id);run('INSERT INTO admin_audit(admin_user_id,action,target_type,target_id,details) VALUES(?,?,?,?,?)',req.user.userId,'verify_supplier','supplier',id,JSON.stringify(d));res.json({ok:true})});
app.get('/api/admin/suppliers/products/pending',auth,requireRole('admin'),(req,res)=>res.json(q(`SELECT p.*,s.business_name AS supplierName FROM supplier_products p JOIN suppliers s ON s.id=p.supplier_id WHERE p.product_auth_status IN ('unverified','documents_pending') ORDER BY p.id`)));
app.post('/api/admin/suppliers/products/:id/verify',auth,requireRole('admin'),(req,res)=>{const status=req.body?.status;if(!['verified','rejected','documents_pending'].includes(status))return fail(res,400,'وضعیت اصالت کالا نامعتبر است');const r=run('UPDATE supplier_products SET product_auth_status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',status,Number(req.params.id));if(!r.changes)return fail(res,404,'محصول پیدا نشد');run('INSERT INTO admin_audit(admin_user_id,action,target_type,target_id,details) VALUES(?,?,?,?,?)',req.user.userId,'verify_supplier_product','supplier_product',Number(req.params.id),JSON.stringify({status}));res.json({ok:true})});
app.get('/api/health',(req,res)=>res.json({ok:true,service:'rahkar-api',time:new Date().toISOString()}));
// Serve the main application explicitly at the root URL.
app.get('/',(req,res)=>{res.set('Cache-Control','no-store');res.sendFile(path.join(__dirname,'public','index.html'))});
app.get('/sw.js',(req,res)=>{res.set('Cache-Control','no-cache');res.sendFile(path.join(__dirname,'public','sw.js'))});
app.use(express.static(path.join(__dirname,'public'),{index:'index.html',maxAge:production?'1h':0}));
app.use((err,req,res,next)=>{if(res.headersSent)return next(err);const msg=err instanceof multer.MulterError?'حجم یا تعداد فایل بیش از حد مجاز است':(err.message||'درخواست نامعتبر');res.status(400).json({error:msg})});
const port=process.env.PORT||3000;app.listen(port,()=>console.log(`Rahkar API listening on ${port}`));
