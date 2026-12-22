import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {execFileSync} from 'node:child_process'

const register=name=>execFileSync(process.execPath,['server.mjs','register',name,'writer'],{stdio:'ignore'})
async function call(name,route,body={}){
  const file=createHash('sha256').update(name).digest('hex')
  const token=readFileSync('/data/'+file+'.token','utf8')
  const r=await fetch('http://127.0.0.1:8787/v1/'+route,{method:'POST',headers:{
    'content-type':'application/json',authorization:'Bearer '+token},body:JSON.stringify(body)})
  assert.equal(r.status,200)
  return r.json()
}
const old={rev:2,request:'legacy-claim'}
if(process.env.UPGRADE_STAGE==='old'){
  register('home')
  assert.equal((await call('home','claim',old)).state,'granted')
  console.log('PASS legacy 272f2e9 pending claim')
}else{
  assert.equal(process.env.UPGRADE_STAGE,'new')
  const s=await call('nas-test','init')
  assert.equal(s.rev,2)
  assert.equal(s.next,3)
  assert.equal(s.view.packet.snapshot.things.tasks[0].status,'done')
  assert.equal((await call('home','claim',old)).state,'inspect')
  assert.equal((await call('home','confirm',old)).state,'done')
  register('laptop')
  assert.equal((await call('laptop','writeback')).confirmed,2)
  const row={...s.view.packet.snapshot.things.tasks[0],title:'synthetic edit'}
  await call('nas-test','push',{id:'upgrade',epoch:s.epoch,n:3,profile:'smoke',
    changes:[{kind:'tasks',id:'demo',base:2,value:row}]})
  const req={request:'new-claim',rev:3,after:2}
  assert.equal((await call('laptop','reserve',req)).state,'reserved')
  assert.equal((await call('laptop','begin',req)).state,'granted')
  assert.equal((await call('laptop','guard',req)).state,'valid')
  const afterPacket=(await call('laptop','init')).view.packet
  assert.equal((await call('laptop','confirm',{...req,afterPacket})).state,'done')
  assert.equal((await call('home','writeback')).confirmed,3)
  console.log('PASS same-volume upgrade, old device and pending claim, second writer confirmed rev=3')
}
