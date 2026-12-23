import assert from 'node:assert/strict'
import {readFileSync,statSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {PC} from './exchange.mjs'

const first=process.env.SMOKE_STAGE==='seed'
assert.ok(first||process.env.SMOKE_STAGE==='restart')
assert.equal(process.getuid(),1000)
assert.equal(statSync('/data').uid,1000)
assert.equal(statSync('/data').mode&0o777,0o700)
const id='nas-test'
if(first){
  for(const [name,role] of [[id,'editor'],['win1','writer'],['win2','writer']])
    execFileSync(process.execPath,['server.mjs','register',name,role],{stdio:'ignore'})
}
const file='/data/'+createHash('sha256').update(id).digest('hex')+'.token'
assert.equal(statSync(file).mode&0o777,0o600)
const token=readFileSync(file,'utf8')
async function call(route,body={},authorized=true,expected=authorized?200:401){
  const headers={'content-type':'application/json'}
  if(authorized) headers.authorization='Bearer '+(authorized===true?token:
    readFileSync('/data/'+createHash('sha256').update(authorized).digest('hex')+'.token','utf8'))
  const base=process.env.SMOKE_TLS==='1'?'https://sync.example.test:8443':'http://127.0.0.1:8787'
  const r=await fetch(base+'/v1/'+route,{method:'POST',headers,body:JSON.stringify(body)})
  assert.equal(r.status,expected)
  return r.json()
}
await call('init',{},false)
const s=await call('init')
const seed={format:1,profile:'smoke',direction:PC,transfer:'first',snapshot:{schema:1,complete:true,source:'siyuan-export-v1',
  zone:'Asia/Shanghai',day:'2026-12-21',seq:1,feeds:{market:{}},things:{tasks:[{id:'demo',order:0,title:'synthetic',status:'todo'}],
  projects:[],areas:[],tags:[]},journal:{stocks:[],plans:[],entries:[],articles:[]}}}

assert.equal(s.rev,first?0:2)
const initial={id:'first',n:1,epoch:s.epoch,seed}
const edit={id:'second',n:2,epoch:s.epoch,profile:'smoke',changes:[
  {kind:'tasks',id:'demo',base:1,value:{...seed.snapshot.things.tasks[0],status:'done'}}
]}
assert.equal((await call('push',initial)).retry,!first)
assert.equal((await call('push',edit)).retry,!first)
const state=await call('init')
assert.equal(state.rev,2)
assert.equal(state.view.packet.snapshot.things.tasks[0].status,'done')
assert.equal(state.next,3)
console.log('PASS',process.env.SMOKE_STAGE,'uid=1000, volume=0700, auth=401/200, rev=2, retry='+!first)

const ticket={rev:2,request:'synthetic-write',after:0}
assert.equal((await call('capabilities')).writeback.protocol,2)
await call('reserve',ticket,true,403)
if(first){
  assert.equal((await call('reserve',ticket,'win2')).state,'reserved')
  await call('reserve',{...ticket,request:'other'},'win1',409)
  assert.equal((await call('begin',ticket,'win2')).state,'granted')
}else{
  assert.equal((await call('begin',ticket,'win2')).state,'inspect')
  await call('confirm',ticket,'win1',409)
  await call('confirm',{...ticket,afterPacket:seed},'win2',409)
  assert.equal((await call('confirm',{...ticket,afterPacket:state.view.packet},'win2')).state,'done')
  assert.equal((await call('writeback',{},'win1')).confirmed,2)
}
console.log('PASS two writers',process.env.SMOKE_STAGE)
