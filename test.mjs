import test,{after} from 'node:test'
import assert from 'node:assert/strict'
import {spawn,execFileSync} from 'node:child_process'
import {once} from 'node:events'
import {randomBytes,randomUUID} from 'node:crypto'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {readFileSync,mkdtempSync,rmSync,mkdirSync,copyFileSync,writeFileSync} from 'node:fs'
import {api,enqueue,flush,sync,relay} from './client.mjs'
import {PC,PHONE,seal,open,fromPhone,toBridge,key} from './exchange.mjs'

let adapter=process.env.GO_SERVER
if(!adapter){
  const tools=mkdtempSync(join(tmpdir(),'layolink-adapter-'))
  after(()=>rmSync(tools,{recursive:true,force:true,maxRetries:5}))
  adapter=join(tools,process.platform==='win32'?'adapter.exe':'adapter')
  execFileSync('go',['test','-c','-o',adapter,'.'])
}

const clone=structuredClone, now=1797854400000
const iso=new Date(now).toISOString()
const task={id:'t',title:'复核虚构账目',status:'todo',order:2,tags:['blue','red'],areaId:'a',projectId:'p',headingId:'h',repeatRule:'weekly'}
const trade={id:'e',stockId:'s',type:'buy',title:'虚构买入',date:'2026-12-21',createdAt:iso,price:12.5,quantity:100,fees:5,feesCurrency:'CNY',priceCurrency:'CNY'}
function fixture(){
  return {format:1,direction:PC,profile:'sandbox',transfer:'seed',companyOrder:['s2','s'],
    snapshot:{schema:1,complete:true,source:'siyuan-export-v1',zone:'Asia/Shanghai',day:'2026-12-21',seq:7,
      things:{tasks:[task,{id:'sub',parentId:'t',title:'清单项',status:'todo',order:0}],
        projects:[{id:'p',name:'示例',areaId:'a',order:0,headings:[{id:'h',title:'分组',order:0}],groupOrder:['h']}],
        areas:[{id:'a',name:'区域',order:0}],tags:[{id:'red',name:'红',order:1},{id:'blue',name:'蓝',order:0}]},
      journal:{stocks:['s','s2'].map((id,i)=>({id,name:'模拟'+i,code:'00000'+i,market:'A股',currency:'CNY',status:'holding'})),
        plans:[{id:'plan',stockId:'s',buyReason:'演示'}],entries:[{id:'review',stockId:'s',type:'review',date:trade.date,title:'复盘',createdAt:iso}],
        articles:[{id:'article',stockId:'s',title:'虚构资料',body:'关联',createdAt:iso}]},feeds:{market:{},rates:{CNY:1}}}}
}
function phone(p){
  const snapshot=clone(p.snapshot)
  snapshot.journal.entries.push(trade)
  return {format:1,profile:p.profile,transfer:'mobile',direction:PHONE,sender:'offline',snapshot,baseline:clone(p.snapshot),companyOrder:p.companyOrder}
}
const error=(status,code)=>e=>e.status===status&&e.result.error===code
const change=(kind,id,base,value)=>({kind,id,base,value})
const edit=(id,n,epoch,...changes)=>({id,n,epoch,profile:'sandbox',changes})
function harness(t){
  const dir=mkdtempSync(join(tmpdir(),'layolink-'))
  let child,url
  const env={...process.env,DATA_DIR:dir,HOST:'127.0.0.1',PORT:'0'}
  env.GO_PROTOCOL_ADAPTER='yes'
  const cli=(...args)=>execFileSync(adapter,args,{env,encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim()
  const register=(id,role='editor')=>readFileSync(join(dir,cli('register',id,role)),'utf8')
  async function start(entry){
    child=spawn(entry?process.execPath:adapter,entry?['--no-warnings',entry]:[],{env,stdio:['ignore','pipe','inherit']})
    const [line]=await once(child.stdout,'data')
    url='http://127.0.0.1:'+line.toString().trim().split(' ')[1]
    assert.equal((await fetch(url+'/health')).status,200)
  }
  async function stop(){
    if(child&&child.exitCode===null&&!child.signalCode){
      const closed=once(child,'close')
      child.kill('SIGKILL')
      await closed
    }
  }
  t.after(async()=>{await stop();rmSync(dir,{recursive:true,force:true,maxRetries:5})})
  return {dir,env,cli,register,start,stop,connect:token=>api(url,token),url:()=>url}
}

test('三设备、离线、分页、双路重放、乱序、故障恢复和权限',async t=>{
  const h=harness(t)
  const homeKey=h.register('home','writer'), mobileKey=h.register('mobile'), laptopKey=h.register('laptop')
  assert.throws(()=>h.register('home','writer'))
  const reader=h.register('viewer','reader')
  await h.start()
  const home=h.connect(homeKey),mobile=h.connect(mobileKey),laptop=h.connect(laptopKey)
  await assert.rejects(h.connect('0'.repeat(64))('init'),error(401,'unauthorized'))
  const initial=await home('init'),{epoch}=initial
  const seed=clone(fixture())
  seed.snapshot.things.tasks[0].future={v:4}
  seed.snapshot.things.projects[0].headings[0].future='保留'
  await home('push',{id:'seed',seed,n:1,epoch})
  const m=await mobile('init'),l=await laptop('init')
  const file=phone(m.view.packet)
  for(const s of [file.baseline,file.snapshot]){
    delete s.things.tasks[0].future
    delete s.things.projects[0].headings[0].future
  }
  file.snapshot.things.tasks[0].notes='已登记'
  const first=enqueue(m,fromPhone(m.view,file))
  const second=enqueue(m,edit('next',0,epoch,change('tasks','sub',1,{...task,id:'sub',parentId:'t',title:'检查',repeatRule:undefined})))
  await assert.rejects(mobile('push',second),error(409,'sequence'))
  const folder=join(h.dir,'fake-drive')
  mkdirSync(folder)
  const r=relay(folder,mobileKey)
  const id2=r.submit('push',second)
  await r.pump(mobile)
  assert.throws(()=>r.read(id2))
  const id1=r.submit('push',first)
  assert.ok(!readFileSync(join(folder,id1+'.up.cx')).includes(Buffer.from(trade.title)))
  assert.equal((await relay(folder,laptopKey).pump(laptop)).processed,0)
  assert.deepEqual(await r.pump(async()=>{throw Error('offline')}),{processed:0,skipped:2})
  await flush(mobile,m,()=>{})
  assert.equal(m.queue.length,0)
  await r.pump(mobile)
  assert.equal(r.read(id1).result.retry,true)
  assert.equal(r.read(id2).result.retry,true)
  const duplicate=r.submit('push',first)
  await r.pump(mobile)
  assert.equal(r.read(duplicate).result.rev,2)
  const pullId=r.submit('pull',{cursor:l.cursor})
  await r.pump(mobile)
  assert.throws(()=>r.read(pullId))
  await assert.rejects(mobile('push',{...first,receipt:false}),error(409,'id_reused'))
  const page=await laptop('pull',{cursor:l.cursor,limit:1})
  assert.ok(page.more)
  assert.equal(page.events.length,1)
  await sync(laptop,l)
  assert.equal(l.view.packet.snapshot.journal.entries.filter(x=>x.id==='e').length,1)
  assert.deepEqual(l.view.packet.snapshot.things.tasks[0].future,{v:4})
  assert.equal(l.view.packet.snapshot.things.projects[0].headings[0].future,'保留')
  assert.equal(l.view.packet.received,'mobile')
  await sync(home,initial)
  assert.deepEqual(l.view,initial.view)
  assert.deepEqual(l.view,(await home('init')).view)
  await assert.rejects(h.connect(reader)('push',first),error(403,'forbidden'))
  await assert.rejects(laptop('claim',{rev:3,request:'r'}),error(403,'forbidden'))
  const claim={rev:3,request:'request'}
  assert.equal((await home('claim',claim)).state,'granted')
  assert.equal((await home('claim',claim)).state,'inspect')
  await assert.rejects(home('claim',{...claim,request:'other'}),error(409,'claim_taken'))
  await home('confirm',claim)
  await assert.rejects(home('pull',{cursor:l.cursor}),error(410,'reset_required'))
  const backup=join(h.dir,'safe.db')
  h.cli('backup',backup)
  h.cli('revoke','mobile')
  await assert.rejects(mobile('init'),error(401,'unauthorized'))
  await h.stop()
  await h.start()
  assert.deepEqual((await h.connect(homeKey)('init')).view,l.view)
  await assert.rejects(h.connect(mobileKey)('init'),error(401,'unauthorized'))
  await h.stop()
  const restored=join(h.dir,'restore')
  mkdirSync(restored)
  copyFileSync(backup,join(restored,'sync.db'))
  h.env.DATA_DIR=restored
  h.cli('recover')
  await h.start()
  await assert.rejects(h.connect(homeKey)('init'),error(401,'unauthorized'))
  const fresh=h.connect(readFileSync(join(restored,h.cli('register','new','writer')),'utf8'))
  assert.deepEqual((await fresh('init')).view,l.view)
  await assert.rejects(fresh('pull',{cursor:initial.cursor}),error(410,'reset_required'))
})

test('回执丢失后断电重发、顺序冲突、放弃本地修改与重复交易',async t=>{
  const h=harness(t)
  const a=h.register('A'),b=h.register('B')
  await h.start()
  const {epoch}=await h.connect(a)('init')
  const original={epoch,n:1,id:'seed',seed:fixture()}
  await h.connect(a)('push',original)
  const tx=edit('trade',2,epoch,change('entries','e',0,trade))
  tx.orders={companyOrder:{before:['s2','s'],after:['s','s2']}}
  await h.connect(a)('push',tx)
  await h.stop()
  await h.start()
  const A=h.connect(a),B=h.connect(b)
  assert.deepEqual(await A('push',tx),{rev:2,retry:true})
  await assert.rejects(B('push',{...tx,n:1}),error(409,'id_reused'))
  await assert.rejects(B('push',{...tx,id:'other',n:1}),error(409,'conflict'))
  await assert.rejects(B('push',{...edit('order',1,epoch),orders:tx.orders}),error(409,'order_conflict'))
  await B('push',{...edit('skip',1,epoch),discard:true})
  const s=await B('init')
  assert.equal(s.next,2)
  assert.equal(s.rev,3)
  assert.deepEqual(s.view.packet.companyOrder,['s','s2'])
  assert.equal(s.view.packet.snapshot.journal.entries.filter(x=>x.id===trade.id).length,1)
})


test('并发写入、原子回滚、人工合并、删除防复活与重复生成',async t=>{
  const h=harness(t)
  await h.start()
  const a=h.connect(h.register('a')),b=h.connect(h.register('b'))
  const {epoch}=await a('init')
  await a('push',{epoch,id:'seed',n:1,seed:fixture()})
  const update=(version,title)=>change('tasks','t',version,{...task,title})
  const result=await Promise.allSettled([a('push',edit('A',2,epoch,update(1,'A'))),b('push',edit('B',1,epoch,update(1,'B')))])
  assert.equal(result.filter(x=>x.status==='fulfilled').length,1)
  assert.equal(result.find(x=>x.status==='rejected').reason.result.error,'conflict')
  const next=async (call,id,...changes)=>call('push',edit(id,(await call('init')).next,epoch,...changes))
  await next(b,'merge',update(2,'A+B'))
  const child=id=>change('tasks',id,0,{...task,id,recurrenceSourceId:'t'})
  await next(a,'rec',change('tasks','t',3,{...task,status:'done',recurrenceGeneratedAt:now}),child('r1'))
  await assert.rejects(next(b,'dup',child('r2')),error(409,'recurrence_taken'))
  await assert.rejects(next(a,'dangling',change('tasks','t',4,null)),error(422,'parent'))
  await next(a,'del',change('tasks','t',4,null),change('tasks','sub',1,null),change('tasks','r1',1,null))
  await assert.rejects(next(b,'late',change('entries','e',0,trade),update(4,'late')),error(409,'conflict'))
  await assert.rejects(next(b,'restore',update(5,'late')),error(409,'tombstone'))
  await assert.rejects(next(b,'again',child('r3')),error(409,'recurrence_taken'))
  const {view}=await a('init')
  assert.equal(view.versions[key('tasks','t')],5)
  assert.equal(view.packet.snapshot.journal.entries.length,1)
  assert.deepEqual(view.packet.snapshot.things.tasks,[])
})

test('CX1 方向、篡改和基线校验',()=>{
  const k=randomBytes(32).toString('hex'),p=fixture(),bytes=seal(p,k)
  assert.deepEqual(open(bytes,k,PC),p)
  assert.throws(()=>open(bytes,k,PHONE))
  bytes[16]^=1
  assert.throws(()=>open(bytes,k,PC))
  const f=phone(p)
  f.baseline.things.tasks[0].title='错误'
  assert.throws(()=>fromPhone({packet:fixture(),versions:{}},f),/wrong_baseline/)
})

test('独立 CX1 桌面、手机和回传基线',async t=>{
  const pc=fixture(),k=randomBytes(32).toString('hex')
  const h=harness(t)
  await h.start()
  const apiCall=h.connect(h.register('adapter'))
  const {epoch}=await apiCall('init')
  await apiCall('push',{id:pc.transfer,seed:pc,n:1,epoch})
  const state=await apiCall('init')
  const incoming=open(seal(phone(pc),k),k,PHONE)
  const delta=fromPhone(state.view,incoming)
  await apiCall('push',{...delta,n:2,epoch})
  const {view}=await sync(apiCall,state)
  const back=open(seal(toBridge(pc,view),k),k,PHONE)
  assert.deepEqual(back.baseline,pc.snapshot)
  assert.deepEqual(back.snapshot.journal.entries.at(-1),trade)
  assert.equal(back.snapshot.seq,7)
  assert.equal(view.packet.received,incoming.transfer)
})

test('桌面差分、持久队列跨进程补传、目录回执和增量回读',async t=>{
  const h=harness(t),token=h.register('cli')
  await h.start()
  const loc=name=>join(h.dir,name)
  const env={...h.env,SERVER:h.url(),TOKEN_FILE:loc('auth'),STATE:loc('state'),CX_KEY_FILE:loc('key'),RELAY_DIR:loc('relay')}
  mkdirSync(env.RELAY_DIR)
  const k=randomBytes(32).toString('hex')
  writeFileSync(env.TOKEN_FILE,token)
  writeFileSync(env.CX_KEY_FILE,k)
  const pc=fixture(),next=clone(pc)
  next.snapshot.seq++
  next.transfer=randomUUID()
  next.snapshot.things.tags.reverse()
  next.snapshot.things.tasks[0].title='笔记本编辑'
  writeFileSync(loc('before'),seal(pc,k))
  writeFileSync(loc('after'),seal(next,k))
  const cli=(...args)=>execFileSync(process.execPath,['client.mjs',...args],{env,stdio:'pipe'})
  cli('init')
  cli('seed',loc('before'))
  cli('flush')
  cli('pull')
  cli('desktop',loc('before'),loc('after'))
  cli('relay')
  assert.throws(()=>cli('receive'))
  cli('pump')
  cli('receive')
  cli('relay-pull')
  cli('pump')
  cli('receive')
  cli('export',loc('read'))
  assert.deepEqual(open(readFileSync(loc('read')),k,PC).snapshot,next.snapshot)
  assert.deepEqual(JSON.parse(readFileSync(env.STATE)).queue,[])
  const conflicting=edit('stale',3,JSON.parse(readFileSync(env.STATE)).epoch,change('tasks','t',1,task))
  writeFileSync(loc('conflict'),JSON.stringify(conflicting))
  cli('queue',loc('conflict'))
  assert.throws(()=>cli('flush'))
  assert.equal(JSON.parse(readFileSync(env.STATE)).queue.length,1)
  const resolved=edit('resolved',3,conflicting.epoch,change('tasks','t',2,{...task,title:'人工合并'}))
  writeFileSync(loc('resolved'),JSON.stringify(resolved))
  cli('resolve',loc('resolved'),'stale')
  cli('flush')
  cli('pull')
  assert.equal(JSON.parse(readFileSync(env.STATE)).view.packet.snapshot.things.tasks[0].title,'人工合并')
  const {copyDrive}=await import('./drive.mjs')
  const calls=[]
  for(const mode of ['send','inbox','reply','fetch']) copyDrive(mode,env.RELAY_DIR,'mock:sandbox/one',(...args)=>calls.push(args))
  assert.deepEqual(calls.map(x=>x[1][1]),[env.RELAY_DIR,'mock:sandbox/one',env.RELAY_DIR,'mock:sandbox/one'])
  assert.ok(calls.every(x=>x[0]==='rclone'&&x[1][0]==='copy'&&x[1].at(-1).endsWith('.cx')))
  assert.throws(()=>copyDrive('send',env.RELAY_DIR,'',()=>{}))
})

test('两个独立 writer 竞争、撤权、超时、重启和跨版本回读',async t=>{
 const h=harness(t),ka=h.register('a','writer'),kb=h.register('b'),kp=h.register('phone')
 await h.start()
 const a=h.connect(ka),b=h.connect(kb),phone=h.connect(kp)
 const {epoch}=await a('init')
 await a('push',{seed:fixture(),id:'seed',n:1,epoch})
 const request={rev:1,request:'one',after:0}
 await assert.rejects(b('reserve',request),error(403,'forbidden'))
 h.cli('role','b','writer')
 await assert.rejects(phone('writeback'),error(403,'forbidden'))
 await assert.rejects(a('claim',request),error(409,'upgrade_bridge'))
 const other={...request,request:'two'}
 const results=await Promise.allSettled([a('reserve',request),b('reserve',other)])
 assert.equal(results.filter(x=>x.status==='fulfilled').length,1)
 const [win,lose,grant,next]=results[0].status==='fulfilled'?[a,b,request,other]:[b,a,other,request]
 await assert.rejects(lose('begin',grant),error(409,'claim_taken'))
 assert.equal((await win('reserve',grant)).state,'reserved')
 // Simulate elapsed wall time without adding a production clock override.
 const {DatabaseSync}=await import('node:sqlite')
 const db=new DatabaseSync(join(h.dir,'sync.db'))
 db.exec('UPDATE reservation SET expires=0');db.close()
 await assert.rejects(win('begin',grant),error(409,'reservation_expired'))
 await lose('reserve',next)
 assert.equal((await lose('begin',next)).state,'granted')
 assert.equal((await lose('begin',next)).state,'inspect')
 await assert.rejects(win('confirm',next),error(409,'claim_taken'))
 await phone('push',edit('phone',1,epoch,change('tasks','t',1,{...task,title:'新批'})))
 await assert.rejects(win('reserve',{...grant,rev:2}),error(409,'claim_taken'))
 await h.stop();await h.start()
 const owner=h.connect(lose===a?ka:kb),peer=h.connect(win===a?ka:kb)
 assert.equal((await owner('begin',next)).state,'inspect')
 await owner('confirm',{...next,afterPacket:fixture()})
 const status=await peer('writeback')
 assert.equal(status.confirmed,1)
 assert.equal(status.packet.snapshot.things.tasks[0].title,task.title)
 await assert.rejects(peer('reserve',{...grant,rev:2}),error(409,'checkpoint_changed'))
 const handoff={rev:2,after:1,request:'handoff'}
 await peer('reserve',handoff);await peer('begin',handoff);await peer('confirm',{...handoff,afterPacket:(await peer('init')).view.packet})
 await owner('confirm',next)
 assert.equal((await owner('writeback')).confirmed,2)
 h.cli('revoke','b')
 await assert.rejects(h.connect(kb)('writeback'),error(401,'unauthorized'))
})

async function dual(t){
  const h=harness(t)
  const tokens=['a','b','phone','viewer'].map((name,i)=>h.register(name,['writer','writer','editor','reader'][i]))
  await h.start()
  const [a,b,phone,viewer]=tokens.map(h.connect)
  const {epoch}=await a('init')
  await a('push',{seed:fixture(),id:'seed',n:1,epoch,after:0})
  const tx=edit('mobile',1,epoch,change('entries','e',0,trade))
  await phone('push',tx)
  const target=(await b('init')).view.packet
  return {h,tokens,a,b,phone,viewer,epoch,tx,target,req:{rev:2,after:1,request:randomUUID()}}
}

test('仅第二台开机，手机交易回读，角色不可伪造，确认丢失后重试',async t=>{
  const {h,a,b,phone,viewer,target,req,tx}=await dual(t)
  const info=await b('capabilities')
  assert.equal(info.writeback.protocol,2)
  assert.equal(info.writeback.multiple,true)
  for(const call of [phone,viewer]){
    for(const method of ['writeback','reserve','begin','guard','claim','confirm','reconcile']){
      await assert.rejects(call(method,{...req,role:'writer',afterPacket:target}),error(403,'forbidden'))
    }
    await assert.rejects(call('role',{role:'writer'}),error(404,'not_found'))
  }
  assert.equal((await b('writeback',{known:0})).confirmed,1)
  await b('reserve',req)
  assert.equal((await b('begin',req)).state,'granted')
  assert.equal((await b('guard',req)).state,'valid')
  await assert.rejects(a('guard',req),error(409,'claim_taken'))
  assert.throws(()=>h.cli('role','b','reader'))
  assert.throws(()=>h.cli('settle','2'))
  await assert.rejects(b('confirm',req),error(409,'readback_mismatch'))
  await assert.rejects(b('confirm',{...req,afterPacket:fixture()}),error(409,'readback_mismatch'))
  const actual=clone(target)
  actual.snapshot.seq=1
  actual.snapshot.things.tasks.reverse()
  actual.snapshot.things.tasks[1].updated=now
  actual.snapshot.things.projects[0].status='active'
  await b('confirm',{...req,afterPacket:actual})
  assert.equal((await b('confirm',req)).state,'done')
  assert.equal((await b('begin',req)).state,'done')
  assert.equal((await phone('push',tx)).retry,true)
  assert.equal((await a('writeback')).packet.snapshot.journal.entries.filter(x=>x.id==='e').length,1)
  await assert.rejects(a('reserve',{...req,after:2,request:randomUUID()}),error(409,'claim_taken'))
})

test('撤销释放未开始的预约，已开始的写回冻结，接班只核对，不重写',async t=>{
  const {h,tokens,a,b,target,req}=await dual(t)
  await a('reserve',req)
  h.cli('revoke','a')
  await assert.rejects(a('begin',req),error(401,'unauthorized'))
  const newer={...req,request:randomUUID()}
  await b('reserve',newer)
  await b('begin',newer)
  h.cli('revoke','b')
  await assert.rejects(b('guard',newer),error(401,'unauthorized'))
  assert.throws(()=>h.cli('role','b','writer'))
  await h.stop()
  await h.start()
  const c=h.connect(h.register('c','writer'))
  assert.equal((await c('writeback')).pending.frozen,true)
  await assert.rejects(h.connect(tokens[1])('confirm',newer),error(401,'unauthorized'))
  await assert.rejects(c('reserve',{...req,request:randomUUID()}),error(409,'claim_taken'))
  await assert.rejects(c('reconcile',{...newer,afterPacket:fixture()}),error(409,'readback_mismatch'))
  assert.equal((await c('reconcile',{...newer,afterPacket:target})).state,'done')
  assert.equal((await c('writeback')).confirmed,2)
})

test('人工封锁后原请求失效，核实未写才可放弃再领，迟到回执不能覆盖',async t=>{
  const {h,a,b,req,target}=await dual(t)
  await a('reserve',req)
  await a('begin',req)
  assert.throws(()=>h.cli('abandon','2',req.request))
  h.cli('freeze','2',req.request)
  await assert.rejects(a('guard',req),error(409,'inspect_required'))
  await assert.rejects(a('confirm',{...req,afterPacket:target}),error(409,'inspect_required'))
  h.cli('abandon','2',req.request)
  await assert.rejects(a('reserve',req),error(409,'reservation_expired'))
  const next={...req,request:randomUUID()}
  await b('reserve',next)
  await b('begin',next)
  await b('confirm',{...next,afterPacket:target})
  await assert.rejects(a('confirm',{...req,afterPacket:target}),error(409,'claim_taken'))
  assert.equal((await b('writeback')).confirmed,2)
})

test('本地已落盘的原生记录成为基线，混合手机并发时阻止滞后副本重放',async t=>{
  const {a,b,phone,epoch,req,target}=await dual(t)
  const native={...trade,id:'native'}
  const local=clone(fixture())
  local.snapshot.journal.entries.push(native)
  const changes=edit('native-op',2,epoch,change('entries','native',0,native))
  await a('push',{...changes,after:1,afterPacket:local})
  const hand={...req,rev:3}
  const status=await b('writeback')
  assert.equal(status.needsOrigin,true)
  assert.equal(status.confirmed,1)
  await assert.rejects(b('reserve',{...hand,beforePacket:target}),error(409,'checkpoint_changed'))
  await b('reserve',{...hand,beforePacket:local})
  await b('begin',hand)
  const actual=(await b('init')).view.packet
  await b('confirm',{...hand,afterPacket:actual})
  const changed={...task,title:'本机改动'}
  const aligned=clone(actual)
  aligned.snapshot.things.tasks[0]=changed
  await a('push',{...edit('native-edit',3,epoch,change('tasks','t',1,changed)),after:3,afterPacket:aligned})
  assert.equal((await b('writeback')).confirmed,4)
  await assert.rejects(b('push',{...edit('stale',1,epoch,change('entries','native',1,null)),after:3}),error(409,'checkpoint_changed'))
  await phone('push',{...edit('receipt',2,epoch),discard:true,afterPacket:aligned})
  assert.equal((await b('writeback')).confirmed,4)
  assert.equal((await b('init')).view.packet.snapshot.journal.entries.length,3)
})

test('272f2e9 实库升级保留数据、旧游标、未完成请求和既有确认',{skip:!process.env.LEGACY_SERVER},async t=>{
  const h=harness(t),entry=process.env.LEGACY_SERVER
  const register=(id,role)=>{
    const name=execFileSync(process.execPath,['--no-warnings',entry,'register',id,role],{env:h.env,encoding:'utf8',stdio:'pipe'}).trim()
    return readFileSync(join(h.dir,name),'utf8')
  }
  const ka=register('old','writer'),kb=register('laptop','editor')
  assert.throws(()=>register('duplicate','writer'))
  await h.start(entry)
  const a=h.connect(ka),{epoch}=await a('init')
  await a('push',{epoch,id:'seed',seed:fixture(),n:1})
  const req={rev:1,request:'old'}
  await a('claim',req);await a('confirm',req)
  const first=await a('init')
  const second=edit('second',2,epoch,change('entries','e',0,trade))
  await a('push',second)
  const pending={rev:2,request:'inflight'}
  await a('claim',pending)
  const old=await a('init')
  await h.stop()
  const original=readFileSync(join(h.dir,'sync.db')),wal=readFileSync(join(h.dir,'sync.db-wal'))
  h.env.DATA_DIR=join(h.dir,'new-go-volume')
  h.cli('import-cold',h.dir)
  await h.start()
  const updated=h.connect(ka),laptop=h.connect(kb)
  assert.deepEqual((await updated('init')).view,old.view)
  assert.equal((await updated('pull',{cursor:first.cursor})).events.length,1)
  assert.equal((await updated('push',second)).retry,true)
  assert.equal((await updated('claim',pending)).state,'inspect')
  const status=await updated('writeback')
  assert.equal(status.confirmed,1)
  assert.deepEqual(status.packet,first.view.packet)
  h.cli('role','laptop','writer')
  await assert.rejects(laptop('confirm',pending),error(409,'claim_taken'))
  await updated('confirm',pending)
  assert.equal((await laptop('writeback')).confirmed,2)
  assert.equal((await updated('init')).next,3)
  assert.deepEqual(readFileSync(join(h.dir,'sync.db')),original)
  assert.deepEqual(readFileSync(join(h.dir,'sync.db-wal')),wal)
})

test('真实 30 秒预约到期后原 UUID 不能复用，后继成功且旧 begin 被拒',{skip:!process.env.REAL_LEASE},async t=>{
  const {a,b,req,target}=await dual(t)
  const first=await a('reserve',req)
  assert.ok(first.expires>Date.now()+25000)
  await new Promise(resolve=>setTimeout(resolve,Math.max(1,first.expires-Date.now()+75)))
  await assert.rejects(a('reserve',req),error(409,'reservation_expired'))
  const newer={...req,request:randomUUID()}
  await b('reserve',newer)
  await assert.rejects(a('begin',req),error(409,'claim_taken'))
  await b('begin',newer)
  await b('confirm',{...newer,afterPacket:target})
  assert.equal((await a('writeback')).confirmed,2)
})

test('authenticated wake after commit does not consume normal sync slots',async t=>{
 const h=harness(t),keys=['a','b','c','d'].map(id=>h.register(id,'writer')),mobile=h.register('phone')
 await h.start()
 const clients=keys.map(k=>h.connect(k)),phone=h.connect(mobile)
 const {epoch}=await phone('init')
 clients.push(phone)
 await assert.rejects(clients[0]('watch',{epoch:'wrong',rev:0}),error(410,'reset_required'))
 const waits=Promise.all(clients.map(call=>call('watch',{epoch,rev:0})))
 await new Promise(r=>setTimeout(r,120))
 const start=performance.now()
 await phone('push',{epoch,n:1,id:'seed',seed:fixture()})
 assert.deepEqual(await waits,clients.map(()=>({rev:1})))
 const ms=Math.round(performance.now()-start)
 console.log('commit + wake five listeners (ms)',ms)
 assert(ms<3000)
 assert.deepEqual(await clients[0]('watch',{epoch,rev:0}),{rev:1})
})

test('per-device reports require own cursor, presence alone leaves phones unknown',async t=>{
 const h=harness(t),keys=['a','b'].map(id=>h.register(id,'writer')),mobile=h.register('phone')
 await h.start()
 const [a,b]=keys.map(k=>h.connect(k)),phone=h.connect(mobile)
 const {epoch}=await phone('init')
 await a('push',{epoch,n:1,id:'seed',seed:fixture(),after:0})
 const {cursor}=await a('init')
 await assert.rejects(b('receipts',{epoch,verified:1,cursor}),error(409,'checkpoint_changed'))
 await assert.rejects(phone('receipts',{epoch,verified:1,cursor}),error(409,'checkpoint_changed'))
 await a('receipts',{epoch,verified:1,cursor})
 const devices=(await b('receipts',{epoch})).devices
 assert.deepEqual(devices.map(d=>d.verified),[1,null,null])
 assert.equal(devices[0].presence,'online')
 assert.equal(devices[2].presence,'online')
})

test('mobile receipts are scoped, durable, independent of desktop checkpoints and reset on role change',async t=>{
 const h=harness(t),other=harness(t)
 const ka=h.register('A','writer'),kb=h.register('B','writer'),kp=h.register('phone'),kr=h.register('reader','reader')
 const foreign=other.register('phone')
 await h.start()
 await other.start()
 const a=h.connect(ka),p=h.connect(kp),r=h.connect(kr),q=other.connect(foreign)
 const {epoch,cursor}=await p('init')
 const elsewhere=await q('init')
 for(const path of ['watch','receipts']){
   const body=path==='watch'?{epoch,rev:0}:{epoch}
   await assert.rejects(r(path,body),error(403,'forbidden'))
   await assert.rejects(other.connect(kp)(path,body),error(401,'unauthorized'))
   await assert.rejects(q(path,body),error(410,'reset_required'))
 }
 for(const path of ['writeback','reserve','begin','guard','claim','confirm','reconcile'])
   await assert.rejects(p(path),error(403,'forbidden'))
 await assert.rejects(p('watch',{epoch,rev:1}),error(410,'reset_required'))
 await assert.rejects(p('watch',{epoch,rev:-1}),error(422,'invalid'))
 await assert.rejects(p('receipts',{epoch,verified:0,cursor}),error(409,'checkpoint_changed'))
 await a('push',{epoch,n:1,id:'seed',seed:fixture(),after:0})
 const first=await p('pull',{cursor})
 const proof={epoch,verified:1,cursor:first.cursor}
 await q('push',{epoch:elsewhere.epoch,n:1,id:'seed',seed:fixture()})
 await assert.rejects(p('receipts',{...proof,cursor:(await q('init')).cursor}),error(409,'checkpoint_changed'))
 for(const extra of [{id:'B'},{device:'B'},{verified:1.1},{verified:null},{verified:'1'}])
   await assert.rejects(p('receipts',{...proof,...extra}),error(422,'invalid'))
 await assert.rejects(p('receipts',{...proof,verified:2}),error(409,'checkpoint_changed'))
 const verified=res=>res.devices.map(d=>d.verified)
 assert.deepEqual(verified(await p('receipts',{epoch})),[null,null,null,null])
 for(let i=0;i<2;i++) assert.deepEqual(verified(await p('receipts',proof)),[null,null,1,null])
 assert.deepEqual(verified(await q('receipts',{epoch:elsewhere.epoch})),[null])
 await p('push',{...edit('mobile',1,epoch),discard:true})
 await assert.rejects(p('receipts',proof),error(409,'checkpoint_changed'))
 const b=h.connect(kb)
 await assert.rejects(b('receipts',{epoch,verified:2,cursor:(await b('init')).cursor}),error(409,'checkpoint_changed'))
 await h.stop()
 await h.start()
 const phone=h.connect(kp)
 assert.deepEqual(await phone('watch',{epoch,rev:1}),{rev:2})
 const state=await phone('receipts',{epoch})
 assert.deepEqual(verified(state),[null,null,1,null])
 assert.deepEqual(state.devices.map(d=>d.presence),['unseen','unseen','online','unseen'])
 for(const d of state.devices) assert.deepEqual(Object.keys(d).sort(),['id','presence','role','verified'])
 const page=await phone('pull',{cursor:first.cursor})
 assert.equal(page.events.length,1)
 await phone('receipts',{epoch,verified:2,cursor:page.cursor})
 assert.equal((await h.connect(ka)('writeback')).confirmed,1)
 h.cli('role','phone','writer')
 assert.deepEqual(verified(await phone('receipts',{epoch})),[null,null,null,null])
 h.cli('revoke','phone')
 await assert.rejects(phone('receipts',{epoch}),error(401,'unauthorized'))
 assert.deepEqual((await h.connect(ka)('receipts',{epoch})).devices.map(d=>d.id),['A','B','reader'])
})

test('a trade check against an older head is rejected without consuming sequence',async t=>{
 const h=harness(t),pc=h.register('home','writer'),mobile=h.register('phone')
 await h.start()
 const home=h.connect(pc),phone=h.connect(mobile)
 const {epoch}=await home('init')
 await home('push',{epoch,n:1,id:'seed',seed:fixture(),after:0})
 await phone('push',edit('first',1,epoch,change('entries','e',0,trade)))
 const pending={...edit('second',2,epoch,change('entries','other',0,{...trade,id:'other'})),tradeRev:1}
 await assert.rejects(home('push',pending),error(409,'conflict'))
 const state=await home('init')
 assert.equal(state.next,2)
 assert.equal(state.view.packet.snapshot.journal.entries.filter(x=>x.type==='buy').length,1)
})
