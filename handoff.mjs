import {isDeepStrictEqual as equal} from 'node:util'
import {check,kinds,rows,normalized,validate,PC} from './exchange.mjs'

// Compare the public projection exactly as Bridge 1.1 does, ignoring collection
// iteration order, not row.order, companyOrder, business IDs or extension data.
function projection(k,row){
  const r=normalized(k,row)
  if(k==='projects') r.status??='active'
  if(k==='entries'||k==='articles') delete r.updatedAt
  if(k==='stocks') delete r.createdAt
  return r
}
function matches(local,target){
  if(!local||!target||local.direction!==PC||local.profile!==target.profile) return false
  validate(local)
  if(!equal(local.companyOrder??[],target.companyOrder??[])) return false
  for(const k of kinds){
    const expected=new Map(rows(target,k).map(x=>[x.id,projection(k,x)]))
    if(rows(local,k).length!==expected.size||
      rows(local,k).some(x=>!equal(projection(k,x),expected.get(x.id)))) return false
  }
  return true
}

// State transitions run in server.mjs's BEGIN IMMEDIATE, including CLI changes.
// A reservation can expire. A possible external write never times out into a new grant.
export function handoff({db,run,one,get,set,head,replay}){
  const ttl=30000
  db.exec(`
    CREATE TABLE IF NOT EXISTS reservation(slot INTEGER PRIMARY KEY CHECK(slot=1),
      rev INTEGER,device TEXT,request TEXT,expires INTEGER);
    CREATE TABLE IF NOT EXISTS requests(request TEXT PRIMARY KEY,device TEXT NOT NULL,
      rev INTEGER NOT NULL,base INTEGER,phase TEXT NOT NULL,ackBy TEXT);
    CREATE UNIQUE INDEX IF NOT EXISTS single_pending ON claims(done) WHERE done=0;
  `)
  function packetAt(rev){
    if(rev===head()) return JSON.parse(get('view')).packet
    let view=null
    for(const row of db.prepare('SELECT data FROM events WHERE rev<=? ORDER BY rev').iterate(rev))
      view=replay(view,JSON.parse(row.data))
    return view.packet
  }
  function checkpoint(){
    if(get('confirmed')!=null) return Number(get('confirmed'))
    const last=one('SELECT coalesce(max(rev),0) AS rev FROM claims WHERE done=1').rev
    if(last) set('confirmedPacket',JSON.stringify(packetAt(last)))
    set('confirmed',String(last))
    return last
  }
  const pending=()=>one('SELECT rev,device,request FROM claims WHERE done=0')
  const held=()=>one('SELECT * FROM reservation WHERE expires>?',Date.now())
  const ticket=id=>one('SELECT * FROM requests WHERE request=?',id)
  const multiple=()=>one("SELECT count(*) AS n FROM devices WHERE role='writer' AND token IS NOT NULL").n>1
  const protocol=()=>({protocol:2,leaseMs:ttl,readback:'afterPacket',phases:['reserve','begin','guard','confirm']})
  function capabilities(d){
    return {...protocol(),role:d.role,multiple:multiple(),confirmed:checkpoint()}
  }
  function invalidate(id){
    run('DELETE FROM reservation WHERE device=?',id)
    const p=pending()
    if(p?.device===id) freeze(p)
  }
  function freeze(p){
    run("INSERT OR IGNORE INTO requests(request,device,rev,phase) VALUES(?,?,?,'frozen')",p.request,p.device,p.rev)
    run("UPDATE requests SET phase='frozen' WHERE request=?",p.request)
  }
  function admin(cmd,arg,request){
    const p=pending()
    if(cmd==='recover'){
      run('DELETE FROM reservation')
      if(p) freeze(p)
      return
    }
    check(p&&p.rev===Number(arg))
    checkpoint()
    if(cmd==='settle'){
      // Preserve the old CLI only for legacy one-step claims, never bypass a v2 readback.
      check(!ticket(p.request)||ticket(p.request).base==null)
      run('UPDATE claims SET done=1 WHERE rev=?',p.rev)
      return
    }
    check(p.request===request)
    if(cmd==='freeze') return freeze(p)
    check(cmd==='abandon'&&ticket(request)?.phase==='frozen')
    run("UPDATE requests SET phase='abandoned' WHERE request=?",request)
    run('DELETE FROM claims WHERE request=?',request)
    run("DELETE FROM config WHERE k='writingPacket'")
  }
  // A desktop can contribute native rows while a phone change is still outstanding.
  // Don't let another machine replay those rows into its lagging WebDAV replica.
  const origins=()=>JSON.parse(get('origins')??'{}')
  function witnessed(local,expected){
    if(!Object.keys(expected).length) return true
    if(!local||local.direction!==PC||local.profile!==JSON.parse(get('view')).packet.profile) return false
    validate(local)
    const maps=new Map(kinds.map(k=>[k,new Map(rows(local,k).map(x=>[x.id,x]))]))
    return Object.entries(expected).every(([key,value])=>{
      if(key==='companyOrder') return equal(local.companyOrder??[],value)
      const [k,id]=JSON.parse(key)
      const row=maps.get(k).get(id)
      return value===null?!row:row&&equal(projection(k,row),projection(k,value))
    })
  }
  function advance(rev,packet){
    set('confirmedPacket',JSON.stringify(packet))
    set('confirmed',String(rev))
    set('origins','{}')
  }
  function afterPush(d,b,rev,packet){
    if(d.role!=='writer') return
    const local=b.afterPacket??(b.after===0?b.seed:null)
    if(!local) return
    if(matches(local,packet)) return advance(rev,packet)
    const seen=origins()
    for(const {kind,id,value} of b.changes??[]) seen[JSON.stringify([kind,id])]=value
    if(b.orders?.companyOrder) seen.companyOrder=b.orders.companyOrder.after
    check(witnessed(local,seen),'checkpoint_changed',409)
    set('origins',JSON.stringify(seen))
  }
  function beforePush(d,b){
    if(d.role!=='writer') return
    if(b.after!==undefined) check(b.after===checkpoint(),'checkpoint_changed',409)
    if(multiple()||b.after!==undefined||b.afterPacket) check(!pending()&&!held(),'claim_taken',409)
    if(multiple()&&b.afterPacket&&!b.seed) check(b.after===checkpoint(),'checkpoint_changed',409)
  }
  function route(path,d,b){
    check(d.role==='writer','forbidden',403)
    const confirmed=checkpoint(),rev=head(),p=pending(),lease=held()
    if(path==='/v1/writeback'){
      const status={...protocol(),confirmed,rev,busy:p?'writing':lease?'reserved':null,needsOrigin:Object.keys(origins()).length>0}
      if(p) status.pending={...p,frozen:ticket(p.request)?.phase==='frozen'}
      if(lease) status.expires=lease.expires
      if(confirmed&&b.known!==confirmed) status.packet=JSON.parse(get('confirmedPacket'))
      return status
    }
    check(typeof b.request==='string'&&b.request.trim()&&b.request.length<220&&Number.isSafeInteger(b.rev)&&b.rev>0)
    const prior=one('SELECT * FROM claims WHERE request=?',b.request)
    const record=ticket(b.request)
    if(prior){
      const recovery=path==='/v1/reconcile'
      check(prior.rev===b.rev&&(prior.device===d.id||recovery),'claim_taken',409)
      if(prior.done) return {state:'done'}
      const frozen=record?.phase==='frozen'
      check(recovery?frozen:!frozen,'inspect_required',409)
      if(path==='/v1/guard') return {state:'valid',rev:prior.rev}
      if(path!=='/v1/confirm'&&!recovery) return {state:'inspect'}
      const target=get('writingPacket')?JSON.parse(get('writingPacket')):packetAt(prior.rev)
      if(recovery||record?.base!=null) check(matches(b.afterPacket,target),'readback_mismatch',409)
      check(prior.rev>confirmed,'checkpoint_changed',409)
      advance(prior.rev,target)
      run("DELETE FROM config WHERE k='writingPacket'")
      run('UPDATE claims SET done=1 WHERE request=?',b.request)
      run("UPDATE requests SET phase='done',ackBy=? WHERE request=?",d.id,b.request)
      return {state:'done'}
    }
    check(['/v1/reserve','/v1/begin','/v1/claim'].includes(path)&&!p&&b.rev===rev&&rev>confirmed&&
      !one('SELECT rev FROM claims WHERE rev=?',rev),'claim_taken',409)
    const own=lease&&lease.device===d.id&&lease.request===b.request&&lease.rev===rev
    check(!lease||own,'claim_taken',409)
    if(path==='/v1/claim'){
      check(!multiple()&&!lease,'upgrade_bridge',409)
      check(!record,'claim_taken',409)
      run("INSERT INTO requests(request,device,rev,phase) VALUES(?,?,?,'writing')",b.request,d.id,rev)
    }else{
      check(b.after===confirmed,'checkpoint_changed',409)
      if(path==='/v1/reserve'){
        check(witnessed(b.beforePacket,origins()),'checkpoint_changed',409)
        if(own) return {state:'reserved',expires:lease.expires}
        check(!record,'reservation_expired',409)
        const expires=Date.now()+ttl
        run("INSERT INTO requests(request,device,rev,base,phase) VALUES(?,?,?,?,'reserved')",b.request,d.id,rev,confirmed)
        run('INSERT OR REPLACE INTO reservation VALUES(1,?,?,?,?)',rev,d.id,b.request,expires)
        return {state:'reserved',expires}
      }
      check(own&&record?.phase==='reserved'&&record.base===confirmed&&lease.expires>Date.now(),'reservation_expired',409)
      run("UPDATE requests SET phase='writing' WHERE request=?",b.request)
    }
    run('DELETE FROM reservation')
    run('INSERT INTO claims(rev,device,request) VALUES(?,?,?)',rev,d.id,b.request)
    set('writingPacket',JSON.stringify(packetAt(rev)))
    return {state:'granted'}
  }
  return {invalidate,capabilities,admin,beforePush,afterPush,route}
}
