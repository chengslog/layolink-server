'use strict'

// Session scope comes exclusively from GET /api/session. No remote secret is
// put in a URL, history entry, draft, log, preference or persistent browser API.
let isRemote=false,remoteTimer
const remoteErrors={
 remote_disabled:'远程入口已停用。请在可信局域网中核对管理设置。',
 remote_login:'无法验证登录。请核对管理密码，确认已有局域网批准的通行密钥。',
 remote_key:'通行密钥验证未通过。请核对域名和已绑定的密钥后重新开始。',
 remote_pair:'配对码无效、已使用或过期。请在局域网重新发起绑定。',
 remote_challenge:'本次验证已失效。请重新开始，绑定时需重新获取配对码。',
 remote_compare:'核对码不匹配，本次绑定已取消。请确认设备后重新发起。',
 remote_reserved:'该域名已被保留或曾提供其他服务。请使用独立且从未提供过业务服务的子域名。',
 remote_stale:'授权已过期或配置已改变。请刷新后重新核对。',
 remote_not_ready:'请等管理域名的 HTTPS 证书生效后再绑定。',
 remote_device:'请填写 1 到 32 个字符的设备名称。',
 remote_limit:'已绑定 8 把通行密钥。请先移除不再使用的密钥。',
 local_only:'此操作仅能从可信局域网管理入口执行。'
}
const remoteHidden=(key,value)=>`<input type="hidden" name="${key}" value="${esc(value)}">`
const remoteConfirm=label=>`<label class="check confirm-check"><input type="checkbox" name="confirmed" required><span>${label}</span></label>`
const remoteURL=r=>'https://'+r.public
const remoteBadge=r=>r.suspended?badge('已暂停','warn'):!r.enabled?badge('已关闭'):r.ready?badge('已启用','good'):r.certificate?.failed?badge('签发失败','bad'):badge('等待证书','blue')
const remoteRisk=(name,action)=>button(name,'remote-'+action,'','danger btn-sm')
const remoteRow=(name,note,action='',ic='security')=>`<div class="line static remote-row">${tile(ic,'neutral')}<div class="grow"><b>${esc(name)}</b><small>${esc(note)}</small></div>${action}</div>`
const remoteEvents={
 enable:'启用远程管理',disable:'停用远程管理',password:'密码已更新，远程管理已关闭',restore:'数据库已恢复，远程管理已关闭',forget:'已解除域名绑定',
 pair:'开始绑定',approve:'批准通行密钥',cancel:'取消绑定',pairFailed:'绑定失败',revokeKey:'移除通行密钥',
 login:'远程登录',loginFailed:'登录失败',counterFailed:'密钥计数异常，已拒绝登录',logout:'退出登录',logoutSession:'强制退出会话',logoutAll:'退出全部远程会话',
 revoke:'撤销同步设备',disableService:'停用服务转发'
}
function remoteAudit(r){
 const events=r.events||[]
 return card('管理记录',events.length?`<ol class="remote-audit">${events.map(e=>`<li><div class="row"><b>${esc(remoteEvents[e.action]||'安全事件')}</b><time datetime="${esc(e.at)}">${fmt(e.at,true)}</time></div><small>${esc([e.device,e.browser,e.ip].filter(Boolean).join(' · '))}</small></li>`).join('')}</ol>`:'<p>暂无远程管理记录。</p>',tag('最近 100 条'))
}
function remoteSessions(r){
 const list=r.sessions||[]
 return card('远程会话',list.length?list.map((s,i)=>remoteRow(s.device+(s.current?' · 当前':''),[s.browser,s.ip,fmt(s.started)+' 登录',shortTime(s.expires)+' 到期'].join(' · '),remoteRisk(s.current?'退出':'强制退出','logoutSession:'+i),'desktop')).join(''):'<p>当前没有登录的远程会话。</p>',
 list.length?remoteRisk('全部退出','logoutAll'):'')
}

function remoteManagement(){
 const r=state.remote,c=state.certificate
 if(!r)return missing('security')
 const reserved=!!r.domain,canConfigure=certified(c)&&!state.services.broken
 let body='',pairing=''
 if(!r.enabled&&!r.suspended){
  body=`<p>在外网用浏览器登录管理后台。管理员密码和经本机批准的通行密钥缺一不可。</p>`+
   (reserved?dl([['保留的管理地址',previewAddress(remoteURL(r))]]):'')+
   `<ol class="setup-steps"><li>选择专用子域名，复核管理密码。</li><li>确认 CNAME 和公网 HTTPS 入口，等待证书生效。</li><li>用目标设备注册通行密钥，回到本机核对并批准。</li></ol>`+
   (canConfigure?button(reserved?'重新配置':'开始配置','remote-preview','services','primary btn-lg'):
     info('需要有效的同步域名','请先完成同步域名与证书配置，并核对服务转发存储状态。','warn')+button('域名与证书','cert','cert'))+
   (r.cleanup?info('需要清理验证记录','入口已关闭。请核对 DNS 删除权限并重试，完成后可解除绑定。','warn')+
    (!r.certificate?.busy?button('重新清理','remote-retry','refresh'):''):reserved?button('解除域名绑定','remote-forget','','ghost btn-md'):'')
 }else{
  const cert=r.certificate||{}
  body=dl([['远程地址',r.ready?`<a class="remote-address" href="${esc(remoteURL(r))}" target="_blank" rel="noopener noreferrer">${previewAddress(remoteURL(r))}</a>`:previewAddress(remoteURL(r))],
   ['HTTPS 证书',r.ready?'有效至 '+date(cert.expires):esc(cert.stage||'未就绪')],['认证方式','管理密码 + 通行密钥'],['会话时限','空闲 10 分钟 · 最长 1 小时']])+
   (r.suspended?info('环境发生变化','请核对部署地址、端口和配置卷。确认安全后先停用，再重新配置。','warn'):
    cert.failed?info(r.ready?'续期未完成':'证书尚未生效',esc(cert.hint||'请检查解析权限和证书签发状态。'),'warn'):
    !r.ready?info('正在准备 HTTPS','证书通过域名和信任链校验后才能访问，页面会自动更新。'):'')+
   `<div class="actions">${r.ready?button('复制地址','remote-copy','copy','ghost btn-md'):''}${cert.failed&&!cert.busy?button('重新检查','remote-retry','refresh'):''}${remoteRisk('停用远程管理','disable')}</div>`
  if(r.ready){
   const p=r.pair
   if(p){
    const next=p.submitted?'已有设备提交通行密钥。请当面核对设备上的 8 位核对码。':'请在目标浏览器打开管理地址，选择「绑定通行密钥」并输入配对码。'
    pairing+=card('等待批准',`<p>${p.owner?next:'本次绑定须由发起配对的局域网会话批准。'}</p>`+
     dl([['设备名称',esc(p.name)],['有效至',fmt(p.expires,true)],...(p.submitted?[['提交设备',esc(p.browser)],['来源 IP',esc(p.ip)]]:[])])+
     `<div class="actions">${p.owner&&p.submitted?button('核对并批准','remote-approve','check','primary btn-md'):button('刷新进度','refresh','refresh')}${button('取消绑定','remote-cancel','','ghost btn-md')}</div>`)
   }
   pairing+=card('通行密钥',r.devices.length?r.devices.map((d,i)=>remoteRow(d.name,fmt(d.created)+' 绑定',remoteRisk('移除','revokeKey:'+i))).join(''):
    '<p>还没有已批准的密钥。完成第一次绑定后才能远程登录。</p>',!p&&r.devices.length<8?button('绑定设备','remote-pair','plus','primary btn-md'):tag(r.devices.length+' / 8'))
  }
 }
 return stack(card('远程管理',body,remoteBadge(r))+pairing+
  help('能从外网执行哪些操作？','<p>可查看同步状态、转发状态、会话及登录记录，撤销同步设备、停用已有转发或强制退出会话。配置域名、绑定密钥、恢复数据及更改权限等操作仅限局域网。</p><p>使用当前公网 HTTPS 端口。请保留本机管理入口的局域网限制，不要转发或单独放行管理端口。停用后会立刻撤销远程会话和密钥，原 DNS 记录与证书文件保留。</p>')+
  (r.enabled?remoteSessions(r):'')+remoteAudit(r))
}

function remoteDialog(op,title,desc,fields,submit,danger=false){
 dialog(title,`<form data-form="remote-${op}"><p>${desc}</p>${fields}${primary(submit,'btn-md')}</form>`,{mode:danger?'danger':'verify',size:'m'})
 if(danger)modal.querySelector('[type=submit]').classList.add('destructive')
}
function remotePreview(r){
 const zone=state.certificate.zone,label=r.domain?.split('.')[0]||''
 remoteDialog('preview','配置远程管理','仅使用专用子域名。预览会读取解析记录，确认前不会修改 DNS。',
  `<label>管理子域名<span class="suffix"><input name="subdomain" value="${esc(label)}" placeholder="admin" required maxlength="63" autocomplete="off" autocapitalize="none" spellcheck="false" pattern="[a-zA-Z0-9](?:[a-zA-Z0-9\\-]*[a-zA-Z0-9])?" ${label?'readonly':''}><span>.${esc(zone)}</span></span></label>`+password(),'检查并预览')
}
function remoteEnable(plan){
 const rows=[['管理地址',previewAddress(remoteURL(plan))],['解析方式',plan.dns==='add'?'添加 CNAME':'沿用现有 CNAME'],['指向',esc(plan.base)],['证书','自动签发及续期'],['预览有效至',fmt(plan.expires,true)]]
 remoteDialog('enable','确认远程入口','启用后，外网将能访问此域名的登录页。只有已批准的通行密钥才能配合管理密码登录。',
  dl(rows)+remoteHidden('ticket',plan.ticket)+remoteConfirm('已核对专用域名和公网访问范围，保留原局域网管理入口。'),'确认启用')
}
function clearRemoteSecrets(){
 clearTimeout(remoteTimer)
 if(modal.querySelector('form[data-form^=remote-],#pair-once'))closeModal()
}
function remotePairCode(result){
 dialog('在目标设备上绑定',`<p>使用目标浏览器打开以下地址，选择「绑定通行密钥」。请勿转发或截图。</p>
  <p class="remote-address">${previewAddress(remoteURL(result))}</p><small>一次性配对码，有效至 ${fmt(result.expires,true)}</small>
  <div class="secret" id="pair-once"><code id="once">${esc(result.code)}</code>${button('复制','copy-secret','copy','subtle btn-sm')}</div>
  <p>创建后回到本机，核对目标设备显示的 8 位核对码。关闭后无法再次查看配对码。</p>`,
  {size:'m',mode:'verify',footer:button('查看绑定进度','remote-progress','','primary btn-md')})
 secretTimer=setTimeout(closeModal,5*60*1000)
}

async function remoteAction(op,index){
 if(op==='register'||op==='login'){remoteAuth(op);return}
 if(op==='progress'){closeModal();await refresh(true);return}
 const r=isRemote?state:state.remote
 const i=Number(index)
 switch(op){
 case 'preview':return remotePreview(r)
 case 'copy':return copyText(remoteURL(r))
 case 'retry':await api('remote',{operation:'retry'});await refresh(true);notify(r.enabled?'已安排证书检查':'已安排验证记录清理');return
 case 'disable':return remoteDialog(op,'停用远程管理','所有远程会话、待批准的绑定和已批准的通行密钥将立即失效。同步与业务转发继续运行。',remoteConfirm('停用远程入口，保留 DNS 记录与证书文件。'),'确认停用',true)
 case 'forget':return remoteDialog(op,'解除域名绑定','之后可以配置新的管理域名。原 DNS 记录和证书保留，原管理域名仍不能作为业务转发目标。',password()+remoteConfirm('已核对要解除的域名 '+esc(r.domain)),'解除绑定',true)
 case 'pair':return remoteDialog(op,'绑定设备','请为这把通行密钥命名。目标设备须支持通行密钥和屏幕锁验证。每次配对限 5 分钟。',field('设备名称','name','text','required maxlength="32" autocomplete="off" placeholder="例如，常用手机"')+password(),'生成配对码')
 case 'cancel':return remoteDialog(op,'取消绑定','当前配对码和未批准的密钥将立即失效。',remoteHidden('id',r.pair.id)+remoteConfirm('取消「'+esc(r.pair.name)+'」的绑定。'),'确认取消',true)
 case 'approve':return remoteDialog(op,'批准通行密钥','请从已核对的目标设备读取核对码。输入错误会取消本次绑定。',remoteHidden('id',r.pair.id)+
  dl([['设备',esc(r.pair.name)],['浏览器',esc(r.pair.browser)],['来源 IP',esc(r.pair.ip)]])+
  field('核对码','code','text','required maxlength="8" pattern="[0-9a-fA-F]{8}" autocomplete="off" autocapitalize="characters" spellcheck="false"')+
  remoteConfirm('确认在这台设备上创建了通行密钥。'),'批准绑定')
 case 'revokeKey':{
  const item=r.devices[i]
  return remoteDialog(op,'移除通行密钥','使用这把密钥登录的所有会话将立即退出。',remoteHidden('id',item.id)+remoteConfirm('移除「'+esc(item.name)+'」的登录授权。'),'确认移除',true)
 }
 case 'logoutSession':{
  const s=r.sessions[i]
  return remoteDialog(op,'强制退出会话',esc(s.device+' · '+s.ip+' · '+fmt(s.started,true)),remoteHidden('id',s.id)+remoteConfirm('该会话必须重新验证密码和通行密钥。'),'确认退出',true)
 }
 case 'logoutAll':return remoteDialog(op,'退出全部远程会话','当前登录和待验证的远程会话会立即失效，局域网会话保持不变。',remoteConfirm('同时取消尚未批准的绑定。'),'全部退出',true)
 case 'revoke':{
  const d=state.devices[i]
  return remoteDialog(op,'撤销同步设备','令牌将立即失效，未完成的写回会冻结，须回到局域网核对。',remoteHidden('id',d.id)+remoteConfirm('撤销设备「'+esc(d.id)+'」。'),'确认撤销',true)
 }
 case 'disableService':{
  const s=state.services.rules[i]
  return remoteDialog(op,'停用服务转发','新的业务访问将被拒绝。只可从局域网重新启用。',remoteHidden('id',s.domain)+remoteHidden('revision',state.services.revision)+remoteConfirm('停用 '+esc(s.domain)+' 的转发。'),'确认停用',true)
 }
 }
}

function remoteAuth(mode,result){
 clearRemoteSecrets()
 const register=mode==='register',waiting=!!result
 const title=waiting?'等待局域网批准':register?'绑定通行密钥':'远程管理登录'
 document.title=title+' · 叠应同步'
 const supported=window.isSecureContext&&window.PublicKeyCredential&&navigator.credentials
 const text=register?'请在可信局域网的「管理安全 → 远程管理」中生成一次性配对码。':'核对域名后输入管理密码，再使用已批准的通行密钥验证身份。'
 const form=`<form data-form="remote-${register?'register':'login'}" class="authform"><h2>${title}</h2><p>${text}</p>
  ${register?field('一次性配对码','code','password','required autocomplete="off" maxlength="24" minlength="24" pattern="[0-9a-fA-F]{24}" spellcheck="false"'):password()}
  ${primary(register?'创建通行密钥':'使用通行密钥登录')}${button(register?'返回登录':'绑定通行密钥',register?'remote-login':'remote-register','','ghost btn-md')}</form>`
 const body=waiting?`<div class="remote-wait"><h2>${title}</h2><p>在发起配对的局域网页面选择「核对并批准」，核对「${esc(result.name)}」并输入下方核对码。</p>
  <div class="secret"><code id="compare-once">${esc(result.confirmation)}</code></div><small>有效至 ${fmt(result.expires,true)}。关闭后无法重新查看。</small>${button('已批准，前往登录','remote-login','','primary btn-lg')}</div>`:
  supported?form:info('无法使用通行密钥','请使用支持 WebAuthn 的浏览器，并确认 HTTPS 证书受信任。不能仅凭密码登录。','warn')
 app.innerHTML=`<section class="auth"><div class="authbox"><div class="joinBrand"><img src="/logo-vertical.svg?v=2" alt="叠应同步"></div>
  <p class="remote-origin">${icon('security',16)} ${esc(location.host)}</p>${body}<small class="private">仅在可信局域网中恢复或绑定账户</small>${releaseLabel()}</div></section>`
 mountHeader()
 if(waiting)remoteTimer=setTimeout(()=>remoteAuth('login'),Math.max(0,Math.min(300000,Date.parse(result.expires)-Date.now())))
}

// Older WebAuthn implementations still support the same signed ceremonies
// without the Level 3 JSON convenience functions. Only convert binary fields.
function remoteOptions(options,registration){
 const key=options.publicKey
 const parse=registration?'parseCreationOptionsFromJSON':'parseRequestOptionsFromJSON'
 if(PublicKeyCredential[parse])return PublicKeyCredential[parse](key)
 const bytes=v=>Uint8Array.from(atob(v.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))
 const out={...key,challenge:bytes(key.challenge)}
 if(key.user)out.user={...key.user,id:bytes(key.user.id)}
 for(const name of ['excludeCredentials','allowCredentials'])if(key[name])out[name]=key[name].map(c=>({...c,id:bytes(c.id)}))
 return out
}
function remoteProof(credential){
 if(credential.toJSON)return credential.toJSON()
 const encode=v=>btoa(String.fromCharCode(...new Uint8Array(v))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')
 const source=credential.response,response={}
 for(const field of ['attestationObject','clientDataJSON','authenticatorData','signature','userHandle'])if(source[field])response[field]=encode(source[field])
 if(source.getTransports)response.transports=source.getTransports()
 return {id:credential.id,rawId:encode(credential.rawId),type:credential.type,response,authenticatorAttachment:credential.authenticatorAttachment,clientExtensionResults:credential.getClientExtensionResults()}
}
async function remoteCeremony(register,data,form){
 const kind=register?'registration':'login'
 const {options}=await api(kind+'-options',data)
 let proof
 try{
  const publicKey=remoteOptions(options,register)
  const credential=await (register?navigator.credentials.create({publicKey}):navigator.credentials.get({publicKey}))
  proof=remoteProof(credential)
 }catch{
  throw Error(register?'未完成通行密钥创建。请核对设备支持情况，并从局域网重新获取配对码。':'未完成通行密钥验证。请使用已批准的通行密钥重试。')
 }
 if(!form.isConnected)return
 const result=await api(kind+'-finish',proof)
 if(register){remoteAuth('waiting',result);return}
 csrf=result.csrf
 current=frame('overview');page=current.key
 window.history.replaceState({entry:current.id},'')
 await refresh(true)
}
async function remoteSubmit(op,b,form){
 for(const el of form.querySelectorAll('input[type=password],input[name=code]'))el.value=''
 if(op==='register'||op==='login')return remoteCeremony(op==='register',b,form)
 const data={...b,confirmed:!!b.confirmed}
 let result
 try{result=await (isRemote?api(op,data):api('remote',{operation:op,...data}))}
 catch(err){
  if(['remote_compare','remote_stale','route_stale'].includes(err.code)){
   closeModal();await refresh(true);notify(err.message,true);return
  }
  if(err.code==='route_permission')throw Error('请检查当前解析区的读取和添加记录权限。已有解析不会被替换。')
  throw err
 }
 closeModal()
 if(result.signedOut){signOut();return}
 if(op==='preview'){remoteEnable(result);return}
 await refresh(true)
 if(op==='pair'){remotePairCode(result);return}
 notify(({enable:'已保存，正在检查证书',disable:'远程管理已停用',approve:'通行密钥已批准',revokeKey:'密钥已移除',cancel:'绑定已取消',logoutAll:'远程会话已全部退出',logoutSession:'会话已退出',revoke:'同步设备已撤销',disableService:'服务转发已停用',forget:'已解除域名绑定'})[op]||'操作已完成')
}

const remoteTabs={overview:'概览',devices:'同步设备',services:'服务转发',security:'登录安全'}
function remoteNavigate(key){
 if(!Object.hasOwn(remoteTabs,key)||!state)return
 go(key,'',true)
 return refresh(true,true)
}
function remoteShell(){
 const nav=mobile=>Object.entries(remoteTabs).map(([key,title])=>`<button type="button" class="navitem" data-nav="${key}" data-do="${key}">${mobile?`<span class="tab-ico">${icon(key,20)}</span>`:icon(key,19)}<span>${title}</span></button>`).join('')
 app.innerHTML=`<div class="layout remote-layout" data-desktop-root="true"><aside>${brand}<nav aria-label="主导航"><h2>远程管理</h2>${nav(false)}</nav>
  <div class="foot">${icon('security',17)}<div class="grow"><span>远程管理</span>${releaseLabel()}</div>${iconBtn('退出登录','logout','logout','subtle btn-sm')}</div></aside>
  <div class="main"><div class="content"><div id="stale-banner" hidden></div><div id="view"></div></div></div>
  <nav class="tabbar" aria-label="底部导航">${nav(true)}</nav></div>`
 mountHeader()
}
function remoteOverview(){
 const devices=state.devices.filter(d=>!d.revoked),rules=state.services.rules
 return stack(card('远程管理',`<p class="remote-address">${esc(location.host)}</p>`+
   dl([['同步版本',esc(state.rev)],['写回进度',state.pending?'待局域网核对':'已确认至 '+esc(state.confirmed)],['同步证书',state.syncExpires?'有效至 '+date(state.syncExpires):'需在本机检查'],['服务启动',fmt(state.started)]]),badge('已验证','good'))+
  block(line('devices','同步设备',devices.length+' 台有效 · '+devices.filter(d=>d.presence==='online').length+' 台在线','devices')+
   line('services','服务转发',rules.filter(r=>r.ready).length+' / '+rules.length+' 项可访问','services')+
   line('security','登录安全',state.sessions.length+' 个远程会话 · 登录记录','security'))+
  info('权限范围','可撤销同步设备、停用转发或强制退出。配置、授权和恢复操作请使用可信局域网管理入口。')+
  button('退出登录','logout','logout','full ghost btn-md'))
}
function remoteDeviceList(){
 return stack(card('同步设备',state.devices.length?state.devices.map((d,i)=>remoteRow(d.id,[roles[d.role],presenceLabels[presence(d)],d.last?fmt(d.last)+' 访问':''].filter(Boolean).join(' · '),d.revoked?'':remoteRisk('撤销','revoke:'+i),'devices')).join(''):empty('尚无同步设备','请在局域网管理后台添加设备。','devices'))+
  info('撤销会使令牌失效','重新连接需要在局域网中创建新令牌。'))
}
function remoteServiceList(){
 const list=state.services.rules
 return stack(card('服务转发',list.length?list.map((s,i)=>remoteRow(s.name,s.domain+' · '+(s.ready?'可访问':s.enabled?'需检查':'已停用'),s.enabled?remoteRisk('停用','disableService:'+i):'','services')).join(''):empty('尚无业务转发','请在局域网管理后台配置业务服务。','services'))+
  info('保持管理入口独立','停用业务转发会保留现有 DNS 记录和证书。远程管理开关仅在局域网中可用。'))
}
function paintRemote(){
 if(!app.querySelector('.remote-layout'))remoteShell()
 for(const el of app.querySelectorAll('[data-nav]')){
  if(el.dataset.nav===page)el.setAttribute('aria-current','page')
  else el.removeAttribute('aria-current')
 }
 document.title=remoteTabs[page]+' · 叠应远程管理'
 document.getElementById('title').textContent=remoteTabs[page]
 document.getElementById('crumb').innerHTML=page==='overview'?brand.replace('class="brand"','class="small-brand"'):''
 document.getElementById('view').innerHTML=({
  overview:remoteOverview,devices:remoteDeviceList,services:remoteServiceList,
  security:()=>stack(remoteSessions(state)+info('会话保护','连续 10 分钟无操作或登录满 1 小时需重新验证。查看页面时自动刷新不会延长会话。')+remoteAudit(state)+button('退出登录','logout','logout','full ghost btn-md'))
 })[page]()
}
