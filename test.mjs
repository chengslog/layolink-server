import test from 'node:test'
import assert from 'node:assert/strict'
import {spawn,execFileSync} from 'node:child_process'
import {once} from 'node:events'
import {randomBytes,randomUUID} from 'node:crypto'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {readFileSync,mkdtempSync,rmSync,mkdirSync,copyFileSync,writeFileSync} from 'node:fs'
import {api,enqueue,flush,sync,relay} from './client.mjs'
import {PC,PHONE,seal,open,fromPhone,toBridge,key} from './exchange.mjs'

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
  const cli=(...args)=>execFileSync(process.execPath,['--no-warnings','server.mjs',...args],{env,encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim()
  const register=(id,role='editor')=>readFileSync(join(dir,cli('register',id,role)),'utf8')
  async function start(){
    child=spawn(process.execPath,['--no-warnings','server.mjs'],{env,stdio:['ignore','pipe','inherit']})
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
  assert.throws(()=>h.register('second','writer'))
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
