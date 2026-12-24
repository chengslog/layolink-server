// Run with THINGS_ROOT pointing to the inline plugin checkout and
// GO_SERVER pointing to a locally built go test -c adapter. No SiYuan access.
import test from 'node:test'
import assert from 'node:assert/strict'
import {spawn,execFileSync} from 'node:child_process'
import {once} from 'node:events'
import {pathToFileURL} from 'node:url'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {mkdtempSync,readFileSync,rmSync} from 'node:fs'
import {api} from './client.mjs'
const {THINGS_ROOT,GO_SERVER}=process.env
const clone=structuredClone
const task=(id,title=id)=>({id,title,status:'todo',order:1})
const stock={id:'s',name:'Sample',code:'000001',market:'A股',currency:'CNY',status:'holding'}
const trade=(id)=>({id,stockId:'s',type:'buy',title:'buy',date:'2026-12-21',createdAt:'2026-12-21T00:00:00.000Z',price:12.5,quantity:100,fees:5,feesCurrency:'CNY',priceCurrency:'CNY'})
const ledger=rows=>rows.reduce(([shares,cash],x)=>[shares+x.quantity,cash-x.price*x.quantity-x.fees],[0,0])
async function setup(t){
 const load=name=>import(pathToFileURL(join(THINGS_ROOT,'src/layolink',name+'.js')))
 const sdk=(await load('exchange')).default
 const {engine}= (await load('protocol')).default(sdk)
 const dir=mkdtempSync(join(tmpdir(),'inline-test-'))
 const env={...process.env,DATA_DIR:dir,GO_PROTOCOL_ADAPTER:'yes'}
 function register(name,role){
  const file=execFileSync(GO_SERVER,['register',name,role],{env,encoding:'utf8'}).trim()
  return readFileSync(join(dir,file),'utf8')
 }
 const keys=['home','office','phone'].map((name,i)=>register(name,i===2?'editor':'writer'))
 const child=spawn(GO_SERVER,[],{env,stdio:['ignore','pipe','inherit']})
 t.after(async()=>{if(child.exitCode===null){const wait=once(child,'exit');child.kill();await wait}
  rmSync(dir,{recursive:true,force:true,maxRetries:4})})
 const [line]=await once(child.stdout,'data')
 const url='http://127.0.0.1:'+line.toString().trim().split(' ')[1]
 const [home,office,phone]=keys.map(k=>api(url,k))
 function pc(server){
  let disk={},offline=false,lose='',fail=false
  const db={tasks:[],areas:[],projects:[],tags:[],stocks:[],entries:[],plans:[],articles:[]}
  const todos={loadAll:async()=>{},storage:{read:async k=>clone(db[k.split('.')[0]]||[]),
   writeFiles:async updates=>{for(const [k,v] of Object.entries(updates))db[k.split('.')[0]]=clone(v)}}}
  const invest={config:{},savePreferences:async v=>{invest.config=v},store:{
   read:async()=>clone({...db,link:{docID:'doc'}}),
   save:async(k,v)=>{if(fail){fail=false;throw Error('power loss')}
    const list=db[k==='entry'?'entries':k+'s']
    const i=list.findIndex(x=>x.id===v.id)
    if(i<0)list.push(v);else list[i]=v},
   remove:async(k,v)=>{const table=k==='entry'?'entries':k+'s';db[table]=db[table].filter(x=>x.id!==v.id)}
  }}
  async function call(method,b){
   if(offline)throw Error('offline')
   let result
   try{result=await server(method,b)}catch(e){e.code=e.result?.error;throw e}
   if(lose===method){lose='';throw Error('lost receipt')}
   return result
  }
  return {db,invest,get state(){return disk},offline:v=>offline=v,lose:v=>lose=v,fail:()=>fail=true,
   run:answers=>engine({state:clone(disk),save:v=>disk=JSON.parse(JSON.stringify(v)),call,profile:'sandbox',host:()=>({todos,invest})}).run(answers)}
 }
 return {a:pc(home),b:pc(office),phone}
}
const scenario=(name,fn)=>test(name,{skip:!THINGS_ROOT||!GO_SERVER},async t=>fn(await setup(t)))
scenario('two writers, first union, rebase, offline restart, row quarantine and partial decisions',async({a,b,phone})=>{
 await b.run();assert.equal(b.state.rev,0)
 a.db.tasks.push(task('t'),task('other'));b.db.tasks.push(task('office'))
 await a.run();await b.run();await a.run()
 assert.notEqual(a.state.cursor,b.state.cursor)
 assert.equal(a.db.tasks.length,3)
 const find=(pc,id='t')=>pc.db.tasks.find(x=>x.id===id)
 find(a).title='alpha';find(b).notes='beta'
 await a.run();await b.run();await a.run()
 assert.equal(find(a).notes,'beta');assert.equal(find(b).title,'alpha')
 find(a).title='home';find(b).title='office'
 find(a,'other').title='A';find(b,'other').title='B'
 await a.run()
 b.db.tasks.push(task('safe'))
 await b.run()
 assert.equal(b.state.review.issues.length,2)
 assert((await phone('init')).view.packet.snapshot.things.tasks.some(x=>x.id==='safe'))
 a.db.tasks.push(task('incoming'))
 await a.run();await b.run()
 assert(find(b,'incoming'));assert.equal(find(b).title,'office')
 await b.run(['local','']);assert.equal(b.state.review.issues.length,1)
 await b.run(['remote']);await a.run()
 assert(!b.state.review);assert.equal(find(a).title,'office');assert.equal(find(b,'other').title,'A')
 b.offline(true);b.db.tasks.push(task('restart'))
 await assert.rejects(b.run(),/offline/);assert(b.state.offline)
 b.offline(false);b.lose('push');await assert.rejects(b.run(),/lost receipt/);assert(b.state.pending)
 await b.run();await a.run();assert.equal(a.db.tasks.filter(x=>x.id==='restart').length,1)
 assert.equal(a.state.verified,b.state.verified)
})
scenario('legacy phone, crash between stores, same fill replay and two legitimate fills',async({a,b,phone})=>{
 a.db.stocks.push(stock);a.db.tasks.push(task('t'))
 await a.run();await b.run()
 const {epoch,view,next}=await phone('init')
 const body={id:'old-phone',epoch,n:next,profile:view.packet.profile,changes:[
  {kind:'tasks',id:'t',base:1,value:task('t','new')},
  {kind:'entries',id:'first',base:0,value:trade('first')}]}
 await phone('push',body);assert.equal((await phone('push',body)).retry,true)
 a.fail();await assert.rejects(a.run(),/power loss/);assert(a.state.claim)
 assert.equal(a.db.tasks[0].title,'new')
 await a.run();assert(!a.state.claim)
 b.db.entries.push(trade('same'))
 await b.run();assert(b.state.review.issues[0].duplicate)
 assert.deepEqual(ledger(b.db.entries),[100,-1255])
 await b.run(['remote']);assert.deepEqual(ledger(b.db.entries),[100,-1255])
 assert.equal(b.db.entries[0].id,'first')
 b.db.entries.push(trade('another'))
 await b.run();assert(b.state.review.issues[0].duplicate)
 await b.run(['local']);await a.run()
 assert(a.state.review.issues[0].incoming)
 assert.deepEqual(ledger(a.db.entries),[100,-1255])
 await a.run(['remote'])
 for(const pc of [a,b])assert.deepEqual(ledger(pc.db.entries),[200,-2510])
})
scenario('delete vs edit, restore guard, empty database and tombstones',async({a,b,phone})=>{
 a.db.tasks.push(task('t'),task('safe'));await a.run();await b.run()
 const init=await phone('init')
 await phone('push',{id:'deletion',epoch:init.epoch,n:init.next,profile:init.view.packet.profile,
  changes:[{kind:'tasks',id:'t',base:1,value:null}]})
 b.db.tasks[0].title='keep?';await b.run();assert(b.state.review)
 await b.run(['remote']);assert.equal(b.db.tasks.length,1)
 await a.run();assert(a.state.backups.length)
 a.db.tasks[0].notes='later'
 await assert.rejects(a.run({restore:0}),/已有变更/)
 a.db.tasks=[];await assert.rejects(a.run(),/为空/)
 assert.equal((await phone('init')).view.packet.snapshot.things.tasks.length,1)
})

scenario('explicit local backup restore revives a deleted task and pauses',async({a,b})=>{
 a.db.tasks.push(task('t'),task('other'))
 await a.run();await b.run()
 const removed=a.db.tasks.shift()
 a.db['tasks-trash']=[{id:'trash',tasks:[removed]}]
 await a.run();await b.run()
 assert.equal(b.db.tasks.length,1)
 await b.run({restore:0})
 assert.equal(b.state.enabled,false)
 assert.equal(b.db.tasks.length,2)
 assert.equal(b.db['tasks-trash'].length,0)
})
scenario('recover a local edit after a remote deletion under a fresh ID',async({a,b})=>{
 a.db.tasks.push(task('t'),task('safe'))
 await a.run();await b.run()
 a.db['tasks-trash']=[{id:'trash',tasks:[a.db.tasks.shift()]}]
 await a.run()
 b.db.tasks[0].title='retain local'
 await b.run()
 assert(b.state.review.issues[0].canCopy)
 await b.run(['local']);await a.run()
 const copy=a.db.tasks.find(x=>x.title==='retain local')
 assert(copy&&copy.id!=='t')
 assert.equal(a.db.tasks.length,2)
})
scenario('concurrent independent edits and two disjoint nonempty databases',async({a,b})=>{
 a.db.tasks.push(task('first'));b.db.tasks.push(task('second'))
 await Promise.allSettled([a.run(),b.run()])
 await a.run();await b.run();await a.run()
 assert.equal(a.db.tasks.length,2);assert.equal(b.db.tasks.length,2)
 a.db.tasks.find(x=>x.id==='first').notes='home note'
 b.db.tasks.find(x=>x.id==='second').notes='office note'
 await Promise.allSettled([a.run(),b.run()])
 await a.run();await b.run();await a.run()
 for(const x of [a,b]){
  assert.equal(x.db.tasks.find(t=>t.id==='first').notes,'home note')
  assert.equal(x.db.tasks.find(t=>t.id==='second').notes,'office note')
 }
})

test('native investment version log and cash flows on two independent fake AV hosts',
 {skip:!GO_SERVER||!THINGS_ROOT||!process.env.JOURNAL_ROOT},async t=>{
 const {a,b,phone}=await setup(t)
 const load=file=>import(pathToFileURL(join(process.env.JOURNAL_ROOT,file)))
 const {fake}=await load('test/native-fixture.cjs')
 const {cashFlows}=await load('src/funds.cjs')
 for(const pc of [a,b]){
  const fixture=fake()
  await fixture.store.initialize('notebook')
  pc.invest.store=fixture.store
  pc.db.tasks.push(task('safe'))
 }
 await a.invest.store.save('stock',stock)
 await a.invest.store.save('entry',trade('a'))
 await a.run();await b.run()
 const entry=(await b.invest.store.read()).entries[0]
 assert.equal(entry.id,'a')
 await b.invest.store.remove('entry',entry)
 await b.run()
 assert(b.state.review.issues[0].deletedRow)
 await b.run(['remote'])
 for(const pc of [a,b]){
  const snap=await pc.invest.store.read()
  assert.equal(snap.entries.length,1)
  assert.equal(cashFlows(snap),-1255)
 }
 assert.equal((await phone('init')).view.packet.snapshot.journal.entries.length,1)
})

test('journal and Things display one shared status and partial choices, no token exposed',
 {skip:!THINGS_ROOT||!process.env.JOURNAL_ROOT},async()=>{
 const load=file=>import(pathToFileURL(join(process.env.JOURNAL_ROOT,file)))
 const {default:build}=await load('scripts/build.cjs')
 const {Window}=build.dependency('happy-dom')
 const {default:journal}=await load('src/layolink.cjs')
 const get=name=>import(pathToFileURL(join(THINGS_ROOT,'src/layolink',name+'.js')))
 const {startLink}=await get('controller'),{mountPanel}=await get('panel')
 const win=new Window({url:'http://127.0.0.1:6810'})
 const old=[globalThis.window,globalThis.document,globalThis.Event]
 globalThis.window=win;globalThis.document=win.document;globalThis.Event=win.Event
 let root,peer,things
 try{
  const state={device:'home',enabled:true,token:'fake-canary',review:{issues:['1','2'].map(id=>({kind:'tasks',id,why:'conflict',local:task(id),remote:task(id,'new')}))}}
  things=startLink({loadData:async()=>null,eventBus:{on(){},off(){}},store:{},app:{plugins:[]}}, {},
    {vault:{load:()=>state},request:()=>async()=>{throw Error('network not expected')}})
  await things.loaded
  peer=journal.create({name:'siyuan-investment-journal',store:{},loaded:true,views:new Map()},true)
  const el=document.createElement('div'),button=document.createElement('button')
  el.innerHTML=peer.markup
  peer.mount({el});things.bind(button)
  assert.match(button.textContent,/冲突 2 项/)
  assert.equal(el.textContent,button.textContent)
  root=document.createElement('div')
  let selected
  const panel=mountPanel(root,()=>{const label=document.createElement('label'),input=document.createElement('input');label.append(input);return input},
   text=>document.createTextNode(text),{state,run:x=>selected=x,render(){}})
  panel.update({kind:'warn',text:'conflicts'},state,'',false,{peers:[{id:'home',verified:4,presence:'online'},{id:'old-phone'}]})
  assert.match(root.textContent,/最近确认第 4 批/)
  assert.match(root.textContent,/确认版本未知/)
  assert(!root.innerHTML.includes(state.token))
  win.confirm=()=>true
  root.querySelector('select').value='remote'
  await [...root.querySelectorAll('button')].find(b=>b.textContent.includes('应用选择')).onclick()
  assert.deepEqual(selected,['remote',''])
  panel.destroy()
 }finally{
  peer?.close();things?.close();win.close()
  ;[globalThis.window,globalThis.document,globalThis.Event]=old
 }
})
