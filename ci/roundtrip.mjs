import assert from 'node:assert/strict'
import {execFileSync,spawn} from 'node:child_process'
import {once} from 'node:events'
import {readFileSync, writeFileSync, mkdtempSync, rmSync, existsSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join,resolve} from 'node:path'
import {api} from '../client.mjs'

const stage=process.argv[2]||'roundtrip'
assert.ok(['seed','rollback','roundtrip'].includes(stage))
const base=stage==='roundtrip'?mkdtempSync(join(tmpdir(),'layolink-compat-')):resolve(process.argv[3])
const dir=join(base,'data'), info=join(base,'fixture.json')
assert.ok(process.env.PRIOR_SERVER,'Use the bc8dcb7 Git archive as the migration fixture')
const old=resolve(process.env.PRIOR_SERVER)
const env={...process.env,DATA_DIR:dir,HOST:'127.0.0.1',PORT:'0'}
const adapter=process.env.GO_SERVER
const register=(id,role)=>{
  const file=execFileSync(process.execPath,[old,'register',id,role],{env,encoding:'utf8'}).trim()
  return readFileSync(join(dir,file),'utf8')
}
async function run(binary,args,fn){
  const child=spawn(binary,args,{env:{...env,GO_PROTOCOL_ADAPTER:'yes'},stdio:['ignore','pipe','inherit']})
  try {
    const line=await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>{throw Error('server exited early')})])
    const url='http://127.0.0.1:'+line[0].toString().trim().split(' ')[1]
    await fn(key=>api(url,key))
  } finally {
    if(child.exitCode===null&&!child.signalCode){
      const end=once(child,'close')
      child.kill('SIGKILL')
      await end
    }
  }
}
async function seed(){
  assert.ok(!existsSync(dir))
  const home=register('desktop-a','writer'), laptop=register('desktop-b','writer'), phone=register('phone','editor')
  await run(process.execPath,[old],async connect=>{
    const a=connect(home),mobile=connect(phone)
    const {epoch}=await a('init')
    const first={format:1,direction:'chaoxi-desktop-v1',transfer:'initial',profile:'compat',companyOrder:['s'],
      snapshot:{schema:1,complete:true,source:'siyuan-export-v1',zone:'Asia/Shanghai',day:'2026-12-23',seq:1,
      feeds:{market:{},rates:{CNY:1}},things:{tasks:[{id:'t',order:0,title:'模拟待办',status:'todo',extra:'future'}],projects:[],areas:[],tags:[]},
      journal:{stocks:[{id:'s',name:'模拟',market:'A',code:'01000',currency:'CNY',status:'holding'}],entries:[],plans:[],articles:[]}}}
    assert.deepEqual(await a('push',{id:'initial',seed:first,n:1,epoch,after:0}),{rev:1,retry:false})
    const cursor=(await mobile('init')).cursor
    const mobileEdit={id:'queued',n:1,epoch,profile:'compat',changes:[
      {kind:'tasks',id:'t',base:1,value:{...first.snapshot.things.tasks[0],status:'done'}},
      {kind:'entries',id:'trade',base:0,value:{id:'trade',stockId:'s',title:'交易',date:'2026-12-23',createdAt:'2026-12-23T00:00:00Z',type:'buy',quantity:2,price:1.2}}
    ]}
    await mobile('push',mobileEdit)
    const ticket={rev:2,request:'pending-old',after:1}
    await a('reserve',ticket)
    assert.equal((await a('begin',ticket)).state,'granted')
    writeFileSync(info,JSON.stringify({home,laptop,phone,ticket,mobileEdit,cursor,epoch}),{flag:'wx',mode:0o600})
  })
}
async function exercise(){
  const {home,laptop,phone,ticket,mobileEdit,cursor}=JSON.parse(readFileSync(info))
  await run(adapter,[],async connect=>{
    const a=connect(home),b=connect(laptop),m=connect(phone)
    assert.equal((await m('pull',{cursor})).events.length,1)
    assert.equal((await m('push',mobileEdit)).retry,true)
    assert.equal((await a('begin',ticket)).state,'inspect')
    await assert.rejects(b('begin',ticket),e=>e.status===409)
    const afterPacket=(await a('init')).view.packet
    assert.equal(afterPacket.snapshot.things.tasks[0].extra,'future')
    assert.equal((await a('confirm',{...ticket,afterPacket})).state,'done')
    const edit={...mobileEdit,id:'new-edit',n:2,changes:[{kind:'tasks',id:'t',base:2,value:{...afterPacket.snapshot.things.tasks[0],title:'Go edit'}}]}
    assert.deepEqual(await m('push',edit),{rev:3,retry:false})
    const next={rev:3,request:'pending-go',after:2}
    await b('reserve',next)
    await b('begin',next)
  })
}
async function rollback(){
  const {laptop,phone,cursor,epoch}=JSON.parse(readFileSync(info))
  await run(process.execPath,[old],async connect=>{
    const b=connect(laptop),m=connect(phone)
    const s=await m('init')
    assert.equal(s.epoch,epoch)
    assert.equal(s.rev,3)
    assert.equal(s.view.packet.snapshot.things.tasks[0].title,'Go edit')
    assert.equal(s.view.packet.snapshot.journal.entries[0].quantity,2)
    assert.equal((await m('pull',{cursor})).events.length,2)
    const next={rev:3,request:'pending-go',after:2}
    assert.equal((await b('begin',next)).state,'inspect')
    assert.equal((await b('confirm',{...next,afterPacket:s.view.packet})).state,'done')
    assert.equal((await b('writeback')).confirmed,3)
    console.log('PASS bc8dcb7 -> Go -> bc8dcb7: SQLite, credentials, cursor, journal, both pending claims and confirmed rev=3')
  })
}
try{
  if(stage!=='rollback')await seed()
  if(stage==='roundtrip')await exercise()
  if(stage!=='seed')await rollback()
}finally{if(stage==='roundtrip')rmSync(base,{recursive:true,force:true,maxRetries:4})}
