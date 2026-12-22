import {readFileSync,writeFileSync,renameSync,readdirSync,existsSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {pathToFileURL} from 'node:url'
import {randomUUID, hkdfSync,createHash} from 'node:crypto'
import {isDeepStrictEqual as equal} from 'node:util'
import {kinds,rows,validate,normalized} from './exchange.mjs'
import {check,replay,seal,open,PC,PHONE,fromPhone,fromDesktop,toBridge} from './exchange.mjs'

process.umask(0o077)
export function api(url,token){
  const u=new URL(url)
  check(['https:','http:'].includes(u.protocol)&&!u.username&&!u.password)
  return async (method,body={})=>{
    const r=await fetch(new URL('/v1/'+method,u),{method:'POST',redirect:'error',signal:AbortSignal.timeout(30000),
      headers:{'content-type':'application/json',authorization:'Bearer '+token},body:JSON.stringify(body)})
    const data=await r.json()
    if(!r.ok) throw Object.assign(Error(data.error),{status:r.status,result:data})
    return data
  }
}
export async function sync(call,state){
  let more=true
  while(more){
    const page=await call('pull',{cursor:state.cursor,limit:10})
    for(const event of page.events) state.view=replay(state.view,event)
    Object.assign(state,{cursor:page.cursor,rev:page.rev,next:page.next})
    more=page.more
  }
  return state
}
function save(file,data){
  const tmp=file+'.'+randomUUID()+'.tmp'
  writeFileSync(tmp,data,{mode:0o600,flag:'wx',flush:true})
  renameSync(tmp,file)
}
export function enqueue(state,change){
  const q=state.queue??=[]
  const n=q.length?q.at(-1).n+1:state.next
  q.push({...change,n,epoch:state.epoch})
  return q.at(-1)
}
export async function flush(call,state,commit){
  while(state.queue?.length){
    const b=state.queue[0]
    await call('push',b)
    state.next=b.n+1
    state.queue.shift()
    commit(state)
  }
}
const UP='layolink-request-v1',DOWN='layolink-response-v1'
export function relay(folder,token){
  check(folder&&/^[a-f0-9]{64}$/.test(token))
  const key=Buffer.from(hkdfSync('sha256',Buffer.from(token,'hex'),'layolink','relay-v1',32)).toString('hex')
  const path=(id,type)=>join(folder,id+'.'+type+'.cx')
  return {
    submit(method,body){
      const id=randomUUID()
      check(['push','pull','init'].includes(method))
      save(path(id,'up'),seal({direction:UP,id,method,body},key))
      return id
    },
    read(id){
      check(/^[0-9a-f-]{36}$/.test(id))
      const p=open(readFileSync(path(id,'down')),key,DOWN)
      check(p.id===id)
      return p
    },
    async pump(call){
      let processed=0, skipped=0
      for(const name of readdirSync(folder).sort()){
        if(!/^[0-9a-f-]{36}\.up\.cx$/.test(name)) continue
        const id=name.slice(0,36)
        if(existsSync(path(id,'down'))) continue
        try{
          const p=open(readFileSync(path(id,'up')),key,UP)
          check(p.id===id&&['push','pull','init'].includes(p.method))
          const result=await call(p.method,p.body)
          save(path(id,'down'),seal({direction:DOWN,id,result},key))
          processed++
        }catch(e){
          if(e.status===409 && e.result.error!=='sequence'){
            save(path(id,'down'),seal({direction:DOWN,id,error:e.result.error},key))
          }
          skipped++
        }
      }
      return {processed,skipped}
    }
  }
}
const fingerprint=p=>createHash('sha256').update(JSON.stringify(p)).digest('hex')

async function main(){
  const [cmd,file,out]=process.argv.slice(2)
  const env=process.env
  const token=readFileSync(env.TOKEN_FILE,'utf8').trim()
  const call=api(env.SERVER||'http://127.0.0.1:8787',token)
  const db=env.STATE||'client.json'
  const persist=s=>save(db,JSON.stringify(s))
  const pairing=()=>readFileSync(env.CX_KEY_FILE,'utf8').replace(/\s/g,'')
  if(cmd==='pump') return console.log(await relay(env.RELAY_DIR,token).pump(call))
  if(cmd==='init'){
    check(!existsSync(db),'state_exists')
    return persist(await call('init'))
  }
  const s=JSON.parse(readFileSync(db,'utf8'))
  if(cmd==='pull') persist(await sync(call,s))
  else if(cmd==='flush') await flush(call,s,persist)
  else if(cmd==='resolve'){
    const first=s.queue?.[0]
    const replacement=JSON.parse(readFileSync(file,'utf8'))
    check(first&&first.id===out&&replacement.id&&replacement.id!==first.id,'check_original')
    const current=await call('init')
    check(current.next===first.n&&current.epoch===s.epoch&&current.rev===s.rev,'pull_and_review')
    s.queue[0]={...replacement,n:first.n,epoch:s.epoch}
    delete s.pending
    persist(s)
  }else if(cmd==='forget-request'){
    check(s.pending?.id&&s.pending.id===file,'check_request')
    delete s.pending
    persist(s)
  }
  else if(cmd==='relay'||cmd==='relay-pull'){
    const method=cmd==='relay'?'push':'pull'
    check(!s.pending,'relay_pending')
    const body=method==='push'?s.queue?.[0]:{cursor:s.cursor,limit:1}
    check(body,'empty_queue')
    s.pending={method,id:relay(env.RELAY_DIR,token).submit(method,body),body}
    persist(s)
  }else if(cmd==='receive'){
    const {method,id,body}=s.pending
    const {result,error}=relay(env.RELAY_DIR,token).read(id)
    delete s.pending
    if(error){persist(s);check(false,error)}
    if(method==='push'){
      if(JSON.stringify(s.queue?.[0])===JSON.stringify(body)){
        s.queue.shift()
        s.next=body.n+1
      }
    }else if(body.cursor===s.cursor){
      for(const event of result.events) s.view=replay(s.view,event)
      Object.assign(s,{cursor:result.cursor,rev:result.rev,next:result.next})
      console.log(result.more?'more':'caught up')
    }
    persist(s)
  }else if(cmd==='anchor'){
    const pc=open(readFileSync(file),pairing(),PC)
    validate(pc)
    const current=s.view.packet
    check(pc.profile===current.profile && equal(pc.companyOrder??[],current.companyOrder??[]),'wrong_profile_or_order')
    for(const k of kinds){
      check(equal(rows(pc,k).map(x=>normalized(k,x)),rows(current,k).map(x=>normalized(k,x))),'desktop_diverged')
    }
    s.anchor=fingerprint(pc)
    persist(s)
  }else if(cmd==='desktop'){
    const decode=f=>open(readFileSync(f),pairing(),PC)
    const prior=decode(file),next=decode(out)
    check(fingerprint(prior)===s.anchor,'unverified_baseline')
    enqueue(s,fromDesktop(s.view,prior,next))
    s.anchor=fingerprint(next)
    persist(s)
  }
  else if(cmd==='seed'||cmd==='phone'||cmd==='queue'){
    const change=cmd==='queue'?JSON.parse(readFileSync(file,'utf8')):open(readFileSync(file),pairing(),cmd==='seed'?PC:PHONE)
    if(cmd==='seed'){check(!s.view&&!s.queue?.length);s.anchor=fingerprint(change)}
    enqueue(s,cmd==='seed'?{id:change.transfer,seed:change}:cmd==='phone'?fromPhone(s.view,change):change)
    persist(s)
  }else if(cmd==='export') save(file,seal(s.view.packet,pairing()))
  else if(cmd==='bridge'){
    check(!s.claim,'inspect_previous_claim')
    check(!existsSync(out)&&!s.queue?.length,'check_output_or_queue')
    const baseline=open(readFileSync(file),pairing(),PC)
    check(fingerprint(baseline)===s.anchor,'unverified_baseline')
    const data=seal(toBridge(baseline,s.view),pairing())
    s.claim={rev:s.rev,request:randomUUID()}
    persist(s)
    try {check((await call('claim',s.claim)).state==='granted')}
    catch(e){
      if([401,403,409].includes(e.status)){delete s.claim;persist(s)}
      throw e
    }
    writeFileSync(out,data,{flag:'wx',mode:0o600,flush:true})
  }else if(cmd==='confirm'){
    check(s.claim)
    await call('confirm',s.claim)
    delete s.claim
    delete s.anchor
    persist(s)
  }else throw Error()
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)
  main().catch(e=>{console.error(e.result?.error??'client failed');process.exitCode=1})
