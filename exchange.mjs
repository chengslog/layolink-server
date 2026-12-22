import {randomBytes, createCipheriv, createDecipheriv, randomUUID} from 'node:crypto'
import {isDeepStrictEqual as equal} from 'node:util'

export const PC='chaoxi-desktop-v1', PHONE='chaoxi-phone-v1'
export const kinds=['tasks','projects','areas','tags','stocks','plans','entries','articles']
export const rows=(p,k)=>p.snapshot[kinds.indexOf(k)<4?'things':'journal'][k]
export const key=(kind,id)=>JSON.stringify([kind,id])
export const valid=s=>typeof s==='string' && s.trim() && s.length<220 && !['prototype','constructor','__proto__'].includes(s)
export function check(ok,error='invalid',status=422,extra={}) {
  if(!ok) throw Object.assign(new Error(error),{status,result:{error,...extra}})
}
export function seal(packet,hex) {
  const nonce=randomBytes(12), c=createCipheriv('aes-256-gcm',Buffer.from(hex,'hex'),nonce)
  c.setAAD(Buffer.from(packet.direction))
  const bytes=Buffer.from(JSON.stringify(packet))
  check(bytes.length<=33554432)
  return Buffer.concat([Buffer.from('CX1'),nonce,c.update(bytes),c.final(),c.getAuthTag()])
}
export function open(bytes,hex,direction) {
  check(bytes.length>31 && bytes.length<=33554463 && bytes.subarray(0,3).toString()==='CX1')
  const c=createDecipheriv('aes-256-gcm',Buffer.from(hex,'hex'),bytes.subarray(3,15))
  c.setAAD(Buffer.from(direction))
  c.setAuthTag(bytes.subarray(-16))
  const packet=JSON.parse(Buffer.concat([c.update(bytes.subarray(15,-16)),c.final()]).toString())
  check(packet.direction===direction)
  return packet
}
function table(a) {
  check(Array.isArray(a))
  const m=new Map(a.map(x=>[x.id,x]))
  check(m.size===a.length && [...m.keys()].every(valid),'duplicate_or_invalid_id')
  return m
}
const date=d=>/^\d{4}-\d\d-\d\d$/.test(d) && Number.isFinite(Date.parse(d)) && new Date(d).toISOString().startsWith(d)
const ref=(m,id)=>id==null || m.has(id)
export function validate(p) {
  const s=p.snapshot
  check(p.format===1 && [PC,PHONE].includes(p.direction) && valid(p.profile) && p.profile.length<=128 &&
    valid(p.transfer) && p.transfer.length<199 && (p.direction===PHONE)===(p.baseline!=null))
  check(s.schema===1 && s.complete===true && s.source==='siyuan-export-v1' && s.zone==='Asia/Shanghai' &&
    date(s.day) && Number.isSafeInteger(s.seq) && s.seq>0 && s.feeds?.market && !Array.isArray(s.feeds.market))
  const [tasks,projects,areas,tags,stocks,plans,entries,articles]=kinds.map(k=>table(rows(p,k)))
  for(const m of [tasks,tags]){
    const done=new Set()
    for(const x of m.values()){
      const seen=new Set()
      let id=x.id
      while(id!=null && !done.has(id)){
        check(m.has(id)&&!seen.has(id),'parent')
        seen.add(id)
        id=m.get(id).parentId
      }
      for(const v of seen) done.add(v)
    }
  }
  for(const m of [projects,areas,tags]) for(const x of m.values()) check(x.name.trim() && Number.isSafeInteger(x.order))
  const headings=new Map()
  for(const x of projects.values()){
    check(ref(areas,x.areaId) && ['active','onhold','completed','canceled'].includes(x.status??'active'))
    headings.set(x.id,table(x.headings??[]))
    for(const h of x.headings??[]) check(h.title.trim()&&Number.isSafeInteger(h.order))
  }
  for(const x of tasks.values()){
    check(x.title.trim() && Number.isSafeInteger(x.order) && ['todo','done','canceled'].includes(x.status) &&
      ref(areas,x.areaId) && ref(projects,x.projectId) && (!x.headingId||headings.get(x.projectId)?.has(x.headingId)) &&
      (x.tags??[]).every(id=>tags.has(id)) && x.reminder==null &&
      (x.repeatRule==null||['daily','weekdays','weekly','monthly','yearly'].includes(x.repeatRule)),'task')
    if(x.recurrenceSourceId!=null) check(valid(x.recurrenceSourceId)&&x.id!==x.recurrenceSourceId)
  }
  for(const x of stocks.values()) check(x.name.trim()&&x.market&&x.code&&/^[A-Z]{3}$/.test(x.currency)&&['holding','closed'].includes(x.status))
  check(new Set([...plans.values()].map(x=>x.stockId)).size===plans.size)
  for(const x of plans.values()) check(stocks.has(x.stockId))
  for(const m of [articles,entries]) for(const x of m.values()){
    check(ref(stocks,x.stockId)&&typeof x.title==='string'&&typeof x.createdAt==='string')
    if(m===articles) check(x.type==null)
    else {
      check(date(x.date)&&['buy','sell','review','thought'].includes(x.type))
      if(['buy','sell'].includes(x.type)) check(stocks.has(x.stockId)&&Number.isFinite(x.quantity)&&x.quantity>0&&Number.isFinite(x.price)&&x.price>0)
    }
  }
  const order=p.companyOrder??[]
  check(Array.isArray(order)&&new Set(order).size===order.length&&order.every(id=>stocks.has(id)),'company_order')
}

// Preserve extensions omitted by typed Codable clients. Absence of a known optional field clears it.
const fields=new Set(('id title notes status priority created updated startDate deadline someday completedDate repeatRule recurrenceSourceId recurrenceGeneratedAt projectId goalStageId areaId parentId headingId tags order blockId name headings groupOrder collapsedGroups goal color market code currency createdAt hidden endedAt stockId buyReason valuation positionLimit invalidation exit reviewDate type body date price quantity fees priceCurrency feesCurrency exchangeRate connectChannel settlementStatus settlementDate actualTurnoverCny actualAmountCny feeSource tradeFx note publishedAt url source author updatedAt collapsed stages archived standalone condition result requestedDate rateToCny kind channel side rateSide').split(' '))
function extend(old,x) {
  if(!old||!x||typeof x!=='object') return x
  if(Array.isArray(x)){
    const byId=new Map(Array.isArray(old)?old.filter(v=>v?.id).map(v=>[v.id,v]):[])
    return x.map(v=>v?.id?extend(byId.get(v.id),v):v)
  }
  return Object.fromEntries([...Object.entries(old).filter(([k])=>!fields.has(k)&&!Object.hasOwn(x,k)),
    ...Object.entries(x).map(([k,v])=>[k,extend(old[k],v)])])
}
export function normalized(kind,row){
  const r={...row}
  if(['tasks','projects','areas'].includes(kind)){
    delete r.updated
    delete r.created
    r.notes??=''
  }
  if(kind==='tasks'){r.tags??=[];r.priority??='none'}
  if(kind==='projects') r.headings??=[]
  return r
}
export function fromDesktop(view,prior,next) {
  validate(prior)
  validate(next)
  check(prior.direction===PC && next.direction===PC && prior.profile===next.profile &&
    next.snapshot.seq>prior.snapshot.seq && equal(prior.companyOrder??[],view.packet.companyOrder??[]),'desktop_baseline')
  const baseline=view.packet.snapshot
  const snapshot=structuredClone(next.snapshot)
  snapshot.seq=baseline.seq
  for(const k of kinds){
    const old=rows(prior,k), stored=rows(view.packet,k)
    check(equal(old.map(x=>normalized(k,x)),stored.map(x=>normalized(k,x))),'desktop_baseline')
    const original=table(stored), list=rows({snapshot},k)
    for(let i=0;i<list.length;i++){
      const entry=original.get(list[i].id)
      if(entry&&equal(normalized(k,entry),normalized(k,list[i]))) list[i]=entry
    }
  }
  const delta=fromPhone(view,{...next,direction:PHONE,snapshot,baseline})
  delta.receipt=false
  return delta
}
export function fromPhone(view,file) {
  validate(file)
  const p=view.packet
  check(file.direction===PHONE && file.profile===p.profile && file.snapshot.seq===p.snapshot.seq &&
    file.baseline.seq===p.snapshot.seq,'wrong_baseline')
  const changes=[],orders={}
  for(const kind of kinds){
    const base=table(rows(p,kind)), next=table(rows(file,kind))
    const supplied=rows({snapshot:file.baseline},kind)
    check(equal(extend([...base.values()],supplied),[...base.values()]),'wrong_baseline')
    for(const id of new Set([...base.keys(),...next.keys()])){
      const old=base.get(id), value=extend(old,next.get(id))
      if(equal(old,value)) continue
      check(kind!=='stocks'||(value&&!value.hidden&&!old?.hidden),'desktop_stock_only')
      changes.push({kind,id,base:view.versions[key(kind,id)]??0,value:value??null})
    }
    if(!equal([...base.keys()],[...next.keys()])) orders[kind]={before:[...base.keys()],after:[...next.keys()]}
  }
  if(file.companyOrder && !equal(p.companyOrder??[],file.companyOrder)) orders.companyOrder={before:p.companyOrder??[],after:file.companyOrder}
  return {id:file.transfer,profile:p.profile,changes,orders,receipt:true}
}
export function toBridge(desktop,view) {
  validate(desktop)
  check(desktop.direction===PC&&desktop.profile===view.packet.profile)
  const snapshot=structuredClone(view.packet.snapshot)
  snapshot.seq=desktop.snapshot.seq
  return {format:1,direction:PHONE,transfer:randomUUID(),profile:desktop.profile,sender:'LayoLink',
    snapshot,baseline:desktop.snapshot,companyOrder:view.packet.companyOrder}
}
export function replay(view,event) {
  if(event.seed) view={packet:event.seed,versions:{}}
  const p=view.packet
  for(const kind of kinds){
    const list=rows(p,kind), map=table(list)
    if(event.seed) for(const id of map.keys()) view.versions[key(kind,id)]=1
    for(const c of event.changes??[]) if(c.kind===kind){
      if(c.value===null) map.delete(c.id)
      else map.set(c.id,c.value)
      view.versions[key(kind,c.id)]=c.base+1
    }
    const order=event.orders?.[kind]
    if(order){
      check(order.length===map.size&&new Set(order).size===map.size&&order.every(id=>map.has(id)),'order')
      p.snapshot[kinds.indexOf(kind)<4?'things':'journal'][kind]=order.map(id=>map.get(id))
    }else if(!event.seed) p.snapshot[kinds.indexOf(kind)<4?'things':'journal'][kind]=[...map.values()]
  }
  if(event.orders?.companyOrder) p.companyOrder=event.orders.companyOrder
  p.snapshot.seq=event.seq
  p.transfer=event.transfer
  if(event.received) p.received=event.received
  return view
}
