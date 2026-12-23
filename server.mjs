import {DatabaseSync} from 'node:sqlite'
import {handoff} from './handoff.mjs'
import {createServer} from 'node:http'
import {createHash,randomBytes,randomUUID,createHmac} from 'node:crypto'
import {mkdirSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {isDeepStrictEqual as equal} from 'node:util'
import {check,valid,kinds,rows,key,validate,replay,PC} from './exchange.mjs'

process.umask(0o077)
const dir=process.env.DATA_DIR||'./data'
mkdirSync(dir,{recursive:true})
const db=new DatabaseSync(join(dir,'sync.db'))
const run=(sql,...args)=>db.prepare(sql).run(...args)
const one=(sql,...args)=>db.prepare(sql).get(...args)
const secret=()=>randomBytes(32).toString('hex')
const hash=x=>createHash('sha256').update(x).digest('hex')
const json=JSON.stringify
db.exec(`
 PRAGMA busy_timeout=5000;
 PRAGMA journal_mode=WAL;
 PRAGMA synchronous=FULL;
 CREATE TABLE IF NOT EXISTS config(k TEXT PRIMARY KEY,v TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,token TEXT UNIQUE,role TEXT,n INTEGER DEFAULT 0);
 DROP INDEX IF EXISTS writer;
 CREATE TABLE IF NOT EXISTS events(rev INTEGER PRIMARY KEY,id TEXT UNIQUE,device TEXT,n INTEGER,digest TEXT,data TEXT);
 CREATE TABLE IF NOT EXISTS recurrence(source TEXT PRIMARY KEY,child TEXT UNIQUE);
 CREATE TABLE IF NOT EXISTS claims(rev INTEGER PRIMARY KEY,device TEXT,request TEXT UNIQUE,done INTEGER DEFAULT 0);
`)
const get=k=>one('SELECT v FROM config WHERE k=?',k)?.v
const set=(k,v)=>run('INSERT OR REPLACE INTO config VALUES(?,?)',k,v)
run("INSERT OR IGNORE INTO config VALUES('epoch',?)",secret())
function atomic(fn){
  db.exec('BEGIN IMMEDIATE')
  try {const r=fn(); db.exec('COMMIT');return r}
  catch(e){db.exec('ROLLBACK');throw e}
}
const head=()=>one('SELECT coalesce(max(rev),0) AS rev FROM events').rev
const desktops=handoff({db,run,one,get,set,head,replay})
function cursor(device,rev){
  return rev+'.'+createHmac('sha256',get('epoch')).update(json([device,rev])).digest('hex')
}
function parseCursor(device,c){
  const rev=Number(String(c).split('.')[0])
  check(Number.isSafeInteger(rev)&&rev>=0&&rev<=head()&&cursor(device,rev)===c,'reset_required',410)
  return rev
}
function remember(x){
  const prior=one('SELECT child FROM recurrence WHERE source=?',x.recurrenceSourceId)
  check((!prior||prior.child===x.id)&&!one('SELECT source FROM recurrence WHERE child=? AND source<>?',x.id,x.recurrenceSourceId),'recurrence_taken',409)
  run('INSERT OR IGNORE INTO recurrence VALUES(?,?)',x.recurrenceSourceId,x.id)
}
function build(b,view){
  if(!view){
    check(b.seed?.direction===PC&&b.seed.transfer===b.id,'seed_required',409)
    validate(b.seed)
    for(const t of rows(b.seed,'tasks')) if(t.recurrenceSourceId) remember(t)
    return {seed:b.seed,seq:b.seed.snapshot.seq,transfer:b.id}
  }
  const p=view.packet
  check(!b.seed&&b.profile===p.profile,'profile')
  check(Array.isArray(b.changes)&& (b.changes.length||b.receipt||b.discard===true||Object.keys(b.orders??{}).length))
  if(b.discard) check(!b.changes.length&&!b.receipt&&!b.orders)
  const seen=new Set(),orders={}
  const current=Object.fromEntries(kinds.map(k=>[k,new Map(rows(p,k).map(x=>[x.id,x]))]))
  for(const c of b.changes){
    const {kind,id,base,value}=c
    const k=key(kind,id)
    check(kinds.includes(kind)&&valid(id)&&!seen.has(k)&&(value===null||value?.id===id))
    seen.add(k)
    const version=view.versions[k]??0,old=current[kind].get(id)
    check(base===version,'conflict',409,{kind,id,version,deleted:!old})
    check(old||!version,'tombstone',409)
    check(old||value,'missing')
    if(kind==='tasks'&&value?.recurrenceSourceId) remember(value)
  }
  for(const [k,o] of Object.entries(b.orders??{})){
    check((kinds.includes(k)||k==='companyOrder')&&Array.isArray(o.after))
    const actual=k==='companyOrder'?p.companyOrder??[]:[...current[k].keys()]
    check(equal(o.before,actual),'order_conflict',409)
    orders[k]=o.after
  }
  const event={changes:b.changes,orders,seq:p.snapshot.seq+1,transfer:randomUUID()}
  if(b.receipt) event.received=b.id
  return event
}
function push(d,b){
  check(d.role!=='reader','forbidden',403)
  check(valid(b.id)&&b.id.length<199&&Number.isSafeInteger(b.n)&&b.n>0)
  const digest=hash(json(b))
  const prev=one('SELECT device,digest,rev FROM events WHERE id=?',b.id)
  if(prev){
    check(prev.device===d.id&&digest===prev.digest,'id_reused',409)
    return {rev:prev.rev,retry:true}
  }
  check(d.n+1===b.n,'sequence',409,{expected:d.n+1})
  check(b.epoch===hash(get('epoch')),'reset_required',410)
  desktops.beforePush(d,b)
  const view=JSON.parse(get('view')??'null')
  const event=build(b,view)
  const next=replay(view,event)
  validate(next.packet)
  check(Buffer.byteLength(json(next.packet))<=33554432,'snapshot_too_large',413)
  set('view',json(next))
  const rev=head()+1
  desktops.afterPush(d,b,rev,next.packet)
  run('DELETE FROM reservation')
  run('INSERT INTO events VALUES(?,?,?,?,?,?)',rev,b.id,d.id,b.n,digest,json(event))
  run('UPDATE devices SET n=? WHERE id=?',b.n,d.id)
  return {rev,retry:false}
}
function route(path,token,b){
  const d=one('SELECT * FROM devices WHERE token=?',hash(token))
  check(d,'unauthorized',401)
  const rev=head()
  if(path==='/v1/init') return {view:JSON.parse(get('view')??'null'),device:d.id,next:d.n+1,epoch:hash(get('epoch')),cursor:cursor(d.id,rev),rev,writeback:desktops.capabilities(d)}
  if(path==='/v1/capabilities') return {writeback:desktops.capabilities(d)}
  if(['/v1/writeback','/v1/reserve','/v1/begin','/v1/guard','/v1/claim','/v1/confirm','/v1/reconcile'].includes(path))
    return desktops.route(path,d,b)
  if(path==='/v1/push') return push(d,b)
  if(path==='/v1/pull'){
    const start=parseCursor(d.id,b.cursor),limit=b.limit??25
    check(Number.isInteger(limit)&&limit>=1&&limit<=100)
    const events=[]
    let size=0
    for(const row of db.prepare('SELECT data FROM events WHERE rev>? ORDER BY rev LIMIT ?').iterate(start,limit)){
      size+=Buffer.byteLength(row.data)
      if(events.length&&size>8388608) break
      events.push(JSON.parse(row.data))
    }
    const last=start+events.length
    return {events,more:last<rev,rev:last,cursor:cursor(d.id,last),next:d.n+1}
  }
  check(false,'not_found',404)
}
function send(res,status,data){
  res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'})
  res.end(json(data))
}
const options={requestTimeout:30000,headersTimeout:10000}
const handler=async(req,res)=>{
  try {
    if(req.url==='/health'&&req.method==='GET'){
      head()
      return send(res,200,{ok:true})
    }
    check(req.method==='POST'&&req.headers['content-type']==='application/json','json_required',415)
    const token=/^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization)?.[1]
    check(token&&one('SELECT id FROM devices WHERE token=?',hash(token)),'unauthorized',401)
    const parts=[]
    let size=0
    for await(const chunk of req){
      size+=chunk.length
      check(size<=36*1024*1024,'too_large',413)
      parts.push(chunk)
    }
    const body=JSON.parse(Buffer.concat(parts).toString())
    send(res,200,atomic(()=>route(req.url,token,body)))
  }catch(e){
    if(e.result) return send(res,e.status,e.result)
    const bad=e instanceof TypeError||e instanceof SyntaxError||e instanceof RangeError
    send(res,bad?400:503,{error:bad?'invalid':'unavailable'})
  }
}
const [cmd='serve',arg,role]=process.argv.slice(2)
try{
  if(cmd==='https'){
    const {serve}=await import('./tls.mjs')
    await serve(options,handler)
  }else if(cmd==='serve'){
    const server=createServer(options,handler)
    server.maxConnections=64
    server.listen(Number(process.env.PORT??8787),process.env.HOST??'127.0.0.1',()=>console.log('ready',server.address().port))
  }else if(cmd==='register'){
    check(valid(arg)&&['writer','editor','reader'].includes(role))
    const token=secret()
    atomic(()=>{
      run('INSERT INTO devices(id,token,role) VALUES(?,?,?)',arg,hash(token),role)
      writeFileSync(join(dir,hash(arg)+'.token'),token,{flag:'wx',mode:0o600})
    })
    console.log(hash(arg)+'.token')
  }else if(cmd==='role'){
    check(valid(arg)&&['editor','writer','reader'].includes(role))
    atomic(()=>{
      check(!one('SELECT rev FROM claims WHERE device=? AND done=0',arg))
      check(run('UPDATE devices SET role=? WHERE id=? AND token IS NOT NULL',role,arg).changes)
      desktops.invalidate(arg)
    })
  }else if(cmd==='revoke'){
    atomic(()=>{
      check(run('UPDATE devices SET token=NULL WHERE id=?',arg).changes)
      desktops.invalidate(arg)
    })
  }else if(['freeze','abandon','settle'].includes(cmd)){
    atomic(()=>desktops.admin(cmd,arg,role))
  }else if(cmd==='backup'){
    run('VACUUM INTO ?',arg)
  }else if(cmd==='recover'){
    check(one('PRAGMA integrity_check').integrity_check==='ok')
    atomic(()=>{set('epoch',secret());run('UPDATE devices SET token=NULL');desktops.admin('recover')})
  }else throw Error()
}catch{console.error('command failed');process.exitCode=1}
